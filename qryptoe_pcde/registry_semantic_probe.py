"""Synthetic native CycloneDX algorithm identity probes; never operational claims."""
from qryptoe_pcde.registry_identity import candidate, ROWS, REGISTRY_BLOB


def identity_fields(detector, label, version):
    """Experimental projection, not an exporter or consumer risk decision."""
    if version not in ("1.6","1.7"):
        raise ValueError("Unsupported specification version")
    row=candidate(detector,label)
    props={}
    if row["family"] is None:
        return props
    if version=="1.7":
        props["algorithmFamily"]=row["family"]
    if row["primitive"] is not None:
        props["primitive"]=row["primitive"]
    if row["parameter_set_identifier"] is not None:
        props["parameterSetIdentifier"]=row["parameter_set_identifier"]
    return props


def probe_bom(version):
    components=[]
    for i,(detector,label) in enumerate(ROWS,1):
        row=candidate(detector,label)
        if row["status"]=="non_algorithm":
            continue
        props=identity_fields(detector,label,version)
        crypto={"assetType":"algorithm"}
        if props:
            crypto["algorithmProperties"]=props
        components.append({"type":"cryptographic-asset","bom-ref":"probe-"+str(i),
                           "name":row["variant"] or row["family"] or label,
                           "cryptoProperties":crypto,
                           "properties":[
                               {"name":"qryptoe:pcde:evidence_status","value":"synthetic_identifier_probe_not_operational_evidence"},
                               {"name":"qryptoe:pcde:registry_source_label","value":label},
                               {"name":"qryptoe:pcde:registry_blob_sha1","value":REGISTRY_BLOB}]})
    return {"bomFormat":"CycloneDX","specVersion":version,"version":1,"components":components,
            "compositions":[{"aggregate":"incomplete"}]}
