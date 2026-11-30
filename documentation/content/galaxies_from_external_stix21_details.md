# External STIX 2.1 to MISP Galaxies mapping

When importing STIX 2.1 bundles from third-party tools (not produced by MISP), SDOs such as `Attack Pattern`, `Campaign`, `Course of Action`, `Intrusion Set`, `Location`, `Malware`, `Threat Actor`, `Tool` and `Vulnerability` are imported as MISP Galaxy Clusters in the STIX galaxy of their type, `stix-{{object-type}}`, one of the galaxies MISP ships from misp-galaxy. The same galaxies hold the clusters imported from STIX 2.0 objects: each cluster keeps the STIX version of its object in its `spec_version` meta field.

Unlike the internal conversion (which maps back to known MISP galaxy types), the external conversion keeps the original STIX content in these `STIX *` galaxies. The cluster value is the STIX object's `name`, and meta fields are extracted from fields such as `aliases`, `kill_chain_phases`, `external_references`, etc.

As an exception, an `Identity` whose `identity_class` is `class` is mapped to the existing MISP `sector` galaxy rather than a `stix-*` galaxy, and its cluster has no `spec_version` meta field.

{_external_galaxies_from_stix21_mapping_}

## The other detailed mappings

For more detailed mappings, click on one of the links below:
- [Attributes import from STIX 2.1 mapping](stix21_to_misp_attributes.md)
- [Objects import from STIX 2.1 mapping](stix21_to_misp_objects.md)

([Go back to the main documentation](README.md))
