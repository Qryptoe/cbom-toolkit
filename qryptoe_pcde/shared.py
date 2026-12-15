"""Single-inventory, single-read routing for all discovery channels."""
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from functools import partial
from . import detectors, engine, structured, dependencies, configuration

FORMATS = {"token": "qryptoe-pcde-observations/0.1",
           "public_object": "qryptoe-pcde-public-object-observations/0.1",
           "library": "qryptoe-pcde-library-observations/0.1"}
MAX_BATCH_FILES = 16

def routes(relative, include_configuration=False):
    p = Path(relative)
    if p.name.startswith("."):
        return ()
    result = []
    if p.suffix.lower() in engine.EXTENSIONS:
        result.append("token")
    if p.suffix.lower() in structured.EXTENSIONS:
        result.append("public_object")
    if p.name in dependencies.FILENAMES:
        result.append("library")
    if include_configuration and p.name in configuration.FILENAMES:
        result.append("configuration")
    return tuple(result)

def _file(task, include_configuration=False):
    path, rel = task
    targets = routes(rel, include_configuration)
    raw, reason, size = engine.read_bytes(path)
    records = {channel: [] for channel in targets}
    gaps = {channel: [] for channel in targets}
    if reason:
        for channel in targets:
            gaps[channel].append(reason)
        return rel, records, gaps, size
    return _parse((rel, raw, size), include_configuration)

def _parse(task, include_configuration=False):
    rel, raw, size = task
    targets = routes(rel, include_configuration)
    records = {channel: [] for channel in targets}
    gaps = {channel: [] for channel in targets}
    if "public_object" in targets:
        rows, reasons = structured.detect_objects(raw, Path(rel).suffix.lower(), structured._crypto())
        records["public_object"] = [{"path": rel, **row,
                                      "status": "parsed_public_object_not_operationally_verified"} for row in rows]
        gaps["public_object"].extend(reasons)
    if any(k in targets for k in ("token", "library", "configuration")):
        try:
            text = raw.decode("utf-8")
        except UnicodeError:
            for channel in ("token", "library", "configuration"):
                if channel in targets:
                    gaps[channel].append("invalid_utf8")
        else:
            if "token" in targets:
                records["token"] = [{"path": rel, "line": line, "column": col, "detector": group,
                                     "label": label, "status": "source_reference_not_verified"}
                                    for line, col, group, label in detectors.detect(text)]
            if "library" in targets:
                rows, reasons = dependencies.detect_manifest(text, Path(rel).name)
                records["library"] = [{"path": rel, **row} for row in rows]
                gaps["library"].extend(reasons)
            if "configuration" in targets:
                parser = configuration.nginx if Path(rel).name == "nginx.conf" else configuration.sshd
                rows, reasons = parser(text)
                records["configuration"] = [{"path": rel, **row} for row in rows]
                gaps["configuration"].extend(reasons)
    return rel, records, gaps, size

def discover_shared(root, workers=2, cache_path=None, *, include_configuration=False, experiment_content_reuse=False):
    if type(workers) is not int or not 1 <= workers <= 8:
        raise ValueError("Workers must be an integer from 1 to 8")
    if type(experiment_content_reuse) is not bool:
        raise ValueError("Content reuse flag must be boolean")
    if experiment_content_reuse and (workers!=1 or cache_path is not None):
        raise ValueError("Experimental reuse requires serial mode without persistent cache")
    # Fail early when optional parser is missing, even on empty corpora.
    structured._crypto()
    session = None
    if experiment_content_reuse:
        from .qm50_file_reuse import ContentReuseSession
        session = ContentReuseSession()
    elif cache_path is not None:
        from .shared_cache import CacheSession
        session = CacheSession(root, cache_path)
    formats = dict(FORMATS)
    if include_configuration:
        formats['configuration'] = 'qryptoe-pcde-configuration-observations/0.1'
    route = partial(routes, include_configuration=include_configuration)
    parse = partial(_parse, include_configuration=include_configuration)
    file_worker = partial(_file, include_configuration=include_configuration)
    paths, excluded = engine.inventory(Path(root), engine.EXTENSIONS | structured.EXTENSIONS,
                                      extra_filenames=configuration.FILENAMES if include_configuration else ())
    reports = {k: {"format": v, "observations": [], "coverage_gaps": []} for k,v in formats.items()}
    attempts = total = count = 0
    routed = {k: 0 for k in formats}
    def gap(channel, rel, reason):
        nonlocal count
        if count >= engine.MAX_FINDINGS:
            raise ValueError("Unified report limit exceeded")
        reports[channel]["coverage_gaps"].append({"path": rel, "reason": reason})
        count += 1
    # Keep prior per-channel exclusions, even for files eligible only elsewhere.
    for rel, reason in excluded:
        targets = route(rel)
        for channel in reports:
            if reason == "directory_excluded" or channel in targets:
                gap(channel, rel, reason)
            elif channel not in ("library", "configuration"):
                gap(channel, rel, "file_type_excluded")
    for _, rel in paths:
        targets = route(rel)
        for channel in reports:
            if channel in targets:
                routed[channel] += 1
            elif channel not in ("library", "configuration"):
                gap(channel, rel, "file_type_excluded")
    def consume(results):
        nonlocal attempts, total, count
        for rel, records, gaps, size in results:
            attempts += 1
            total += size
            if total > engine.MAX_TOTAL_BYTES:
                raise ValueError("Actual bytes exceed unified corpus limit")
            for channel, rows in records.items():
                if count + len(rows) > engine.MAX_FINDINGS:
                    raise ValueError("Unified report limit exceeded")
                reports[channel]["observations"].extend(rows)
                count += len(rows)
            for channel, reasons in gaps.items():
                for reason in reasons:
                    gap(channel, rel, reason)
    if session is not None:
        consume(session.evaluate(paths, workers, parse, route))
    elif workers > 1 and paths:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            for i in range(0, len(paths), MAX_BATCH_FILES):
                consume(pool.map(file_worker, paths[i:i+MAX_BATCH_FILES]))
    else:
        consume(map(file_worker, paths))
    for report in reports.values():
        report["coverage_gaps"].sort(key=lambda g: (g["path"], g["reason"]))
    metrics = {"mode": "shared", "inventory_passes": 1, "eligible_files": len(paths),
               "read_attempts": attempts, "bytes_read": total, "routed_file_counts": routed,
               "workers_requested": workers}
    if session is not None:
        if experiment_content_reuse:
            metrics["mode"] = "shared_experimental_content_reuse"
            metrics["content_reuse"] = session.finish()
        else:
            metrics["mode"] = "shared_incremental"
            metrics["cache"] = session.finish()
    return tuple(reports.values()), metrics
