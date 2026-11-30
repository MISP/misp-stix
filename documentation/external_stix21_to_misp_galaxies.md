# External STIX 2.1 to MISP Galaxies mapping

When importing STIX 2.1 bundles from third-party tools (not produced by MISP), SDOs such as `Attack Pattern`, `Campaign`, `Course of Action`, `Intrusion Set`, `Location`, `Malware`, `Threat Actor`, `Tool` and `Vulnerability` are imported as MISP Galaxy Clusters in the STIX galaxy of their type, `stix-{object-type}`, one of the galaxies MISP ships from misp-galaxy. The same galaxies hold the clusters imported from STIX 2.0 objects: each cluster keeps the STIX version of its object in its `spec_version` meta field.

Unlike the internal conversion (which maps back to known MISP galaxy types), the external conversion keeps the original STIX content in these `STIX *` galaxies. The cluster value is the STIX object's `name`, and meta fields are extracted from fields such as `aliases`, `kill_chain_phases`, `external_references`, etc.

As an exception, an `Identity` whose `identity_class` is `class` is mapped to the existing MISP `sector` galaxy rather than a `stix-*` galaxy, and its cluster has no `spec_version` meta field.

- attack-pattern
  - STIX
    ```json
    {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": "attack-pattern--19da6e1c-69a8-4c2f-886d-d620d09d3b5a",
        "created_by_ref": "identity--a0c22599-9e58-4da4-96ac-7051603fa951",
        "created": "2020-10-25T16:22:00.000Z",
        "modified": "2020-10-25T16:22:00.000Z",
        "name": "Spear Phishing Attack Pattern used by admin@338",
        "description": "The preferred attack vector used by admin@338 is spear-phishing emails. Using content that is relevant to the target, these emails are designed to entice the target to open an attachment that contains the malicious PIVY server code.",
        "aliases": [
            "Spear Phishing"
        ],
        "kill_chain_phases": [
            {
                "kill_chain_name": "mandiant-attack-lifecycle-model",
                "phase_name": "initial-compromise"
            }
        ],
        "external_references": [
            {
                "source_name": "capec",
                "description": "spear phishing",
                "external_id": "CAPEC-163"
            }
        ]
    }
    ```
  - MISP
    ```json
    {
        "GalaxyCluster": [
            {
                "GalaxyElement": [
                    {
                        "key": "created",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "modified",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "spec_version",
                        "value": "2.1"
                    },
                    {
                        "key": "synonyms",
                        "value": "Spear Phishing"
                    },
                    {
                        "key": "external_id",
                        "value": "CAPEC-163"
                    },
                    {
                        "key": "kill_chain",
                        "value": "mandiant-attack-lifecycle-model:initial-compromise"
                    }
                ],
                "meta": {
                    "created": "2020-10-25T16:22:00Z",
                    "modified": "2020-10-25T16:22:00Z",
                    "spec_version": "2.1",
                    "synonyms": [
                        "Spear Phishing"
                    ],
                    "external_id": "CAPEC-163",
                    "kill_chain": [
                        "mandiant-attack-lifecycle-model:initial-compromise"
                    ]
                },
                "default": false,
                "distribution": "0",
                "uuid": "ef6eb51e-e601-5d4f-8aad-124c4f5507b0",
                "value": "Spear Phishing Attack Pattern used by admin@338",
                "type": "stix-attack-pattern",
                "source": "MISP-Project",
                "description": "The preferred attack vector used by admin@338 is spear-phishing emails. Using content that is relevant to the target, these emails are designed to entice the target to open an attachment that contains the malicious PIVY server code."
            }
        ],
        "description": "Attack Patterns are a type of TTP that describe ways that adversaries attempt to compromise targets. Attack Patterns are used to help categorize attacks, generalize specific attacks to the patterns that they follow, and provide detailed information about how attacks are performed. Clusters imported from STIX Attack Pattern objects. Each cluster keeps the STIX version of the object it comes from (2.0, 2.1, ...) in its `spec_version` meta field.",
        "icon": "map",
        "name": "STIX Attack Pattern",
        "namespace": "stix",
        "type": "stix-attack-pattern",
        "uuid": "d1be94f4-ab3d-4bf7-872f-80b8a5c5758b"
    }
    ```

- campaign
  - STIX
    ```json
    {
        "type": "campaign",
        "spec_version": "2.1",
        "id": "campaign--752c225d-d6f6-4456-9130-d9580fd4007b",
        "created_by_ref": "identity--a0c22599-9e58-4da4-96ac-7051603fa951",
        "created": "2020-10-25T16:22:00.000Z",
        "modified": "2020-10-25T16:22:00.000Z",
        "name": "RRN",
        "description": "Active since 2008, this campaign mostly targets the financial services industry, though we have also seen activity in the telecom, government, and defense sectors.",
        "aliases": [
            "Doppelganger"
        ],
        "first_seen": "2020-10-25T16:22:00Z",
        "objective": "manipulation"
    }
    ```
  - MISP
    ```json
    {
        "GalaxyCluster": [
            {
                "GalaxyElement": [
                    {
                        "key": "created",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "modified",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "first_seen",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "spec_version",
                        "value": "2.1"
                    },
                    {
                        "key": "synonyms",
                        "value": "Doppelganger"
                    },
                    {
                        "key": "objective",
                        "value": "manipulation"
                    }
                ],
                "meta": {
                    "created": "2020-10-25T16:22:00Z",
                    "modified": "2020-10-25T16:22:00Z",
                    "first_seen": "2020-10-25T16:22:00Z",
                    "spec_version": "2.1",
                    "synonyms": [
                        "Doppelganger"
                    ],
                    "objective": "manipulation"
                },
                "default": false,
                "distribution": "0",
                "uuid": "0dd0896b-8834-5025-a4d4-c0f4bbf7d403",
                "value": "RRN",
                "type": "stix-campaign",
                "source": "MISP-Project",
                "description": "Active since 2008, this campaign mostly targets the financial services industry, though we have also seen activity in the telecom, government, and defense sectors."
            }
        ],
        "description": "A Campaign is a grouping of adversarial behaviors that describes a set of malicious activities or attacks (sometimes called waves) that occur over a period of time against a specific set of targets. Campaigns usually have well defined objectives and may be part of an Intrusion Set. Clusters imported from STIX Campaign objects. Each cluster keeps the STIX version of the object it comes from (2.0, 2.1, ...) in its `spec_version` meta field.",
        "icon": "user-secret",
        "name": "STIX Campaign",
        "namespace": "stix",
        "type": "stix-campaign",
        "uuid": "a0769238-f53e-42e8-a758-8c149a1a7301"
    }
    ```

- course-of-action
  - STIX
    ```json
    {
        "type": "course-of-action",
        "spec_version": "2.1",
        "id": "course-of-action--70b3d5f6-374b-4488-8688-729b6eedac5b",
        "created_by_ref": "identity--a0c22599-9e58-4da4-96ac-7051603fa951",
        "created": "2020-10-25T16:22:00.000Z",
        "modified": "2020-10-25T16:22:00.000Z",
        "name": "Analyze with FireEye Calamine Toolset",
        "description": "Calamine is a set of free tools to help organizations detect and examine Poison Ivy infections on their systems. The package includes these components: PIVY callback-decoding tool (ChopShop Module) and PIVY memory-decoding tool (PIVY PyCommand Script).",
        "external_references": [
            {
                "source_name": "Calamine ChopShop Module",
                "description": "The FireEye Poison Ivy decoder checks the beginning of each TCP session for possible PIVY challengeresponse sequences. If found, the module will try to validate the response using one or more passwords supplied as arguments.",
                "url": "https://github.com/fireeye/chopshop"
            },
            {
                "source_name": "Calamine PyCommand Script",
                "description": "Helps locate the PIVY password.",
                "url": "https://github.com/fireeye/pycommands"
            }
        ]
    }
    ```
  - MISP
    ```json
    {
        "GalaxyCluster": [
            {
                "GalaxyElement": [
                    {
                        "key": "created",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "modified",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "spec_version",
                        "value": "2.1"
                    },
                    {
                        "key": "refs",
                        "value": "https://github.com/fireeye/chopshop"
                    },
                    {
                        "key": "refs",
                        "value": "https://github.com/fireeye/pycommands"
                    }
                ],
                "meta": {
                    "created": "2020-10-25T16:22:00Z",
                    "modified": "2020-10-25T16:22:00Z",
                    "spec_version": "2.1",
                    "refs": [
                        "https://github.com/fireeye/chopshop",
                        "https://github.com/fireeye/pycommands"
                    ]
                },
                "default": false,
                "distribution": "0",
                "uuid": "47b461bd-0d5a-5cbc-96de-31515356f087",
                "value": "Analyze with FireEye Calamine Toolset",
                "type": "stix-course-of-action",
                "source": "MISP-Project",
                "description": "Calamine is a set of free tools to help organizations detect and examine Poison Ivy infections on their systems. The package includes these components: PIVY callback-decoding tool (ChopShop Module) and PIVY memory-decoding tool (PIVY PyCommand Script)."
            }
        ],
        "description": "A Course of Action is an action taken either to prevent an attack or to respond to an attack that is in progress. It may describe technical, automatable responses (applying patches, reconfiguring firewalls) but can also describe higher level actions like employee training or policy changes. Clusters imported from STIX Course of Action objects. Each cluster keeps the STIX version of the object it comes from (2.0, 2.1, ...) in its `spec_version` meta field.",
        "icon": "link",
        "name": "STIX Course of Action",
        "namespace": "stix",
        "type": "stix-course-of-action",
        "uuid": "2f92a865-5360-47c3-86fb-4d6f63c5f4a2"
    }
    ```

- identity
  - STIX
    ```json
    {
        "type": "identity",
        "spec_version": "2.1",
        "id": "identity--d8e9f0a1-2b3c-4d5e-8f6a-7b8c9d0e1f2a",
        "created_by_ref": "identity--a0c22599-9e58-4da4-96ac-7051603fa951",
        "created": "2024-01-25T10:18:28.125Z",
        "modified": "2024-01-25T10:18:29.125Z",
        "name": "Financial Services",
        "description": "Activities of the financial services sector",
        "identity_class": "class",
        "sectors": [
            "financial-services"
        ]
    }
    ```
  - MISP
    ```json
    {
        "GalaxyCluster": [
            {
                "GalaxyElement": [
                    {
                        "key": "created",
                        "value": "2024-01-25T10:18:28.125000Z"
                    },
                    {
                        "key": "modified",
                        "value": "2024-01-25T10:18:29.125000Z"
                    }
                ],
                "meta": {
                    "created": "2024-01-25T10:18:28.125000Z",
                    "modified": "2024-01-25T10:18:29.125000Z"
                },
                "default": false,
                "distribution": "0",
                "uuid": "d2ea1531-3ba0-5d28-9d7f-e0332cbf4abb",
                "value": "Financial Services",
                "type": "sector",
                "source": "MISP-Project",
                "description": "Activities of the financial services sector"
            }
        ],
        "description": "Activity sectors",
        "icon": "industry",
        "name": "Sector",
        "namespace": "misp",
        "type": "sector",
        "uuid": "e1bb134c-ae4d-11e7-8aa9-f78a37325439"
    }
    ```

- intrusion-set
  - STIX
    ```json
    {
        "type": "intrusion-set",
        "spec_version": "2.1",
        "id": "intrusion-set--da1065ce-972c-4605-8755-9cd1074e3b5a",
        "created_by_ref": "identity--a0c22599-9e58-4da4-96ac-7051603fa951",
        "created": "2020-10-25T16:22:00.000Z",
        "modified": "2020-10-25T16:22:00.000Z",
        "name": "APT1",
        "description": "APT1 is a single organization of operators that has conducted a cyber espionage campaign against a broad range of victims since at least 2006.",
        "aliases": [
            "Comment Crew",
            "Comment Group",
            "Shady Rat"
        ],
        "first_seen": "2020-10-25T16:22:00Z",
        "goals": [
            "Gather information on victims"
        ],
        "resource_level": "government",
        "primary_motivation": "organizational-gain"
    }
    ```
  - MISP
    ```json
    {
        "GalaxyCluster": [
            {
                "GalaxyElement": [
                    {
                        "key": "created",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "modified",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "first_seen",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "spec_version",
                        "value": "2.1"
                    },
                    {
                        "key": "synonyms",
                        "value": "Comment Crew"
                    },
                    {
                        "key": "synonyms",
                        "value": "Comment Group"
                    },
                    {
                        "key": "synonyms",
                        "value": "Shady Rat"
                    },
                    {
                        "key": "goals",
                        "value": "Gather information on victims"
                    },
                    {
                        "key": "primary_motivation",
                        "value": "organizational-gain"
                    },
                    {
                        "key": "resource_level",
                        "value": "government"
                    }
                ],
                "meta": {
                    "created": "2020-10-25T16:22:00Z",
                    "modified": "2020-10-25T16:22:00Z",
                    "first_seen": "2020-10-25T16:22:00Z",
                    "spec_version": "2.1",
                    "synonyms": [
                        "Comment Crew",
                        "Comment Group",
                        "Shady Rat"
                    ],
                    "goals": [
                        "Gather information on victims"
                    ],
                    "primary_motivation": "organizational-gain",
                    "resource_level": "government"
                },
                "default": false,
                "distribution": "0",
                "uuid": "86ddf25a-5c34-52c8-a9c3-07a06f3cc5d3",
                "value": "APT1",
                "type": "stix-intrusion-set",
                "source": "MISP-Project",
                "description": "APT1 is a single organization of operators that has conducted a cyber espionage campaign against a broad range of victims since at least 2006."
            }
        ],
        "description": "An Intrusion Set is a grouped set of adversarial behaviors and resources with common properties that is believed to be orchestrated by a single organization. An Intrusion Set may capture multiple Campaigns or other activities that are all tied together by shared attributes indicating a commonly known or unknown Threat Actor. Clusters imported from STIX Intrusion Set objects. Each cluster keeps the STIX version of the object it comes from (2.0, 2.1, ...) in its `spec_version` meta field.",
        "icon": "user-secret",
        "name": "STIX Intrusion Set",
        "namespace": "stix",
        "type": "stix-intrusion-set",
        "uuid": "b5ea1bb1-f53f-4c44-849e-a4f5f596ec38"
    }
    ```

- location
  - STIX
    ```json
    {
        "type": "location",
        "spec_version": "2.1",
        "id": "location--84668357-5a8c-4bdd-9f0f-6b50b2535745",
        "created": "2020-10-25T16:22:00.000Z",
        "modified": "2020-10-25T16:22:00.000Z",
        "name": "sweden",
        "description": "Sweden",
        "region": "northern-europe",
        "country": "SE"
    }
    ```
  - MISP
    ```json
    {
        "GalaxyCluster": [
            {
                "GalaxyElement": [
                    {
                        "key": "created",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "modified",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "spec_version",
                        "value": "2.1"
                    },
                    {
                        "key": "country",
                        "value": "SE"
                    },
                    {
                        "key": "region",
                        "value": "northern-europe"
                    }
                ],
                "meta": {
                    "created": "2020-10-25T16:22:00Z",
                    "modified": "2020-10-25T16:22:00Z",
                    "spec_version": "2.1",
                    "country": "SE",
                    "region": "northern-europe"
                },
                "default": false,
                "distribution": "0",
                "uuid": "39dbb684-98cd-579b-9683-c7a2c311de14",
                "value": "sweden",
                "type": "stix-location",
                "source": "misp-stix",
                "description": "Sweden"
            }
        ],
        "description": "A Location represents a geographic location. The location may be described as any, some or all of the following: region (e.g., North America), civic address (e.g. New York, US), latitude and longitude. Clusters imported from STIX Location objects. Each cluster keeps the STIX version of the object it comes from (2.0, 2.1, ...) in its `spec_version` meta field.",
        "icon": "globe",
        "name": "STIX Location",
        "namespace": "stix",
        "type": "stix-location",
        "uuid": "33ee9adb-8dda-418e-9d8c-e360d32e0d20"
    }
    ```

- malware
  - STIX
    ```json
    {
        "type": "malware",
        "spec_version": "2.1",
        "id": "malware--2485b844-4efe-4343-84c8-eb33312dd56f",
        "created_by_ref": "identity--a0c22599-9e58-4da4-96ac-7051603fa951",
        "created": "2020-10-25T16:22:00.000Z",
        "modified": "2020-10-25T16:22:00.000Z",
        "name": "MANITSME",
        "description": "This malware will beacon out at random intervals to the remote attacker. The attacker can run programs, execute arbitrary commands, and easily upload and download files.",
        "malware_types": [
            "backdoor",
            "dropper",
            "remote-access-trojan"
        ],
        "is_family": true,
        "aliases": [
            "ManItsMe"
        ],
        "first_seen": "2020-10-25T16:22:00Z",
        "architecture_execution_envs": [
            "x86-64"
        ],
        "implementation_languages": [
            "c++"
        ],
        "capabilities": [
            "accesses-remote-machines",
            "communicates-with-c2"
        ]
    }
    ```
  - MISP
    ```json
    {
        "GalaxyCluster": [
            {
                "GalaxyElement": [
                    {
                        "key": "created",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "modified",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "first_seen",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "spec_version",
                        "value": "2.1"
                    },
                    {
                        "key": "synonyms",
                        "value": "ManItsMe"
                    },
                    {
                        "key": "architecture_execution_envs",
                        "value": "x86-64"
                    },
                    {
                        "key": "capabilities",
                        "value": "accesses-remote-machines"
                    },
                    {
                        "key": "capabilities",
                        "value": "communicates-with-c2"
                    },
                    {
                        "key": "implementation_languages",
                        "value": "c++"
                    },
                    {
                        "key": "is_family",
                        "value": true
                    },
                    {
                        "key": "malware_types",
                        "value": "backdoor"
                    },
                    {
                        "key": "malware_types",
                        "value": "dropper"
                    },
                    {
                        "key": "malware_types",
                        "value": "remote-access-trojan"
                    }
                ],
                "meta": {
                    "created": "2020-10-25T16:22:00Z",
                    "modified": "2020-10-25T16:22:00Z",
                    "first_seen": "2020-10-25T16:22:00Z",
                    "spec_version": "2.1",
                    "synonyms": [
                        "ManItsMe"
                    ],
                    "architecture_execution_envs": [
                        "x86-64"
                    ],
                    "capabilities": [
                        "accesses-remote-machines",
                        "communicates-with-c2"
                    ],
                    "implementation_languages": [
                        "c++"
                    ],
                    "is_family": true,
                    "malware_types": [
                        "backdoor",
                        "dropper",
                        "remote-access-trojan"
                    ]
                },
                "default": false,
                "distribution": "0",
                "uuid": "d7ec91c0-e001-5992-9258-b0147fc71014",
                "value": "MANITSME",
                "type": "stix-malware",
                "source": "MISP-Project",
                "description": "This malware will beacon out at random intervals to the remote attacker. The attacker can run programs, execute arbitrary commands, and easily upload and download files."
            }
        ],
        "description": "Malware is a type of TTP that represents malicious code. It generally refers to a program that is inserted into a system, usually covertly. The intent is to compromise the confidentiality, integrity, or availability of the victim's data, applications, or operating system (OS) or otherwise annoy or disrupt the victim. Clusters imported from STIX Malware objects. Each cluster keeps the STIX version of the object it comes from (2.0, 2.1, ...) in its `spec_version` meta field.",
        "icon": "optin-monster",
        "name": "STIX Malware",
        "namespace": "stix",
        "type": "stix-malware",
        "uuid": "1597092b-11e8-40ce-8570-18a2b7a49f52"
    }
    ```

- threat-actor
  - STIX
    ```json
    {
        "type": "threat-actor",
        "spec_version": "2.1",
        "id": "threat-actor--6d179234-61fc-40c4-ae86-3d53308d8e65",
        "created_by_ref": "identity--a0c22599-9e58-4da4-96ac-7051603fa951",
        "created": "2020-10-25T16:22:00.000Z",
        "modified": "2020-10-25T16:22:00.000Z",
        "name": "Ugly Gorilla",
        "threat_actor_types": [
            "nation-state",
            "spy"
        ],
        "aliases": [
            "Greenfield",
            "JackWang",
            "Wang Dong"
        ],
        "roles": [
            "malware-author",
            "agent",
            "infrastructure-operator"
        ],
        "resource_level": "government",
        "primary_motivation": "organizational-gain"
    }
    ```
  - MISP
    ```json
    {
        "GalaxyCluster": [
            {
                "GalaxyElement": [
                    {
                        "key": "created",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "modified",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "spec_version",
                        "value": "2.1"
                    },
                    {
                        "key": "synonyms",
                        "value": "Greenfield"
                    },
                    {
                        "key": "synonyms",
                        "value": "JackWang"
                    },
                    {
                        "key": "synonyms",
                        "value": "Wang Dong"
                    },
                    {
                        "key": "primary_motivation",
                        "value": "organizational-gain"
                    },
                    {
                        "key": "resource_level",
                        "value": "government"
                    },
                    {
                        "key": "roles",
                        "value": "malware-author"
                    },
                    {
                        "key": "roles",
                        "value": "agent"
                    },
                    {
                        "key": "roles",
                        "value": "infrastructure-operator"
                    },
                    {
                        "key": "threat_actor_types",
                        "value": "nation-state"
                    },
                    {
                        "key": "threat_actor_types",
                        "value": "spy"
                    }
                ],
                "meta": {
                    "created": "2020-10-25T16:22:00Z",
                    "modified": "2020-10-25T16:22:00Z",
                    "spec_version": "2.1",
                    "synonyms": [
                        "Greenfield",
                        "JackWang",
                        "Wang Dong"
                    ],
                    "primary_motivation": "organizational-gain",
                    "resource_level": "government",
                    "roles": [
                        "malware-author",
                        "agent",
                        "infrastructure-operator"
                    ],
                    "threat_actor_types": [
                        "nation-state",
                        "spy"
                    ]
                },
                "default": false,
                "distribution": "0",
                "uuid": "68f82328-1545-54eb-9f75-bfc6967c172c",
                "value": "Ugly Gorilla",
                "type": "stix-threat-actor",
                "source": "MISP-Project",
                "description": "Ugly gorilla"
            }
        ],
        "description": "Threat Actors are actual individuals, groups, or organizations believed to be operating with malicious intent. A Threat Actor is not an Intrusion Set but may support or be affiliated with various Intrusion Sets, groups, or organizations over time. Clusters imported from STIX Threat Actor objects. Each cluster keeps the STIX version of the object it comes from (2.0, 2.1, ...) in its `spec_version` meta field.",
        "icon": "user-secret",
        "name": "STIX Threat Actor",
        "namespace": "stix",
        "type": "stix-threat-actor",
        "uuid": "83ed0baa-f215-4447-800c-8623ce144c57"
    }
    ```

- tool
  - STIX
    ```json
    {
        "type": "tool",
        "spec_version": "2.1",
        "id": "tool--ce45f721-af14-4fc0-938c-000c16186418",
        "created_by_ref": "identity--a0c22599-9e58-4da4-96ac-7051603fa951",
        "created": "2020-10-25T16:22:00.000Z",
        "modified": "2020-10-25T16:22:00.000Z",
        "name": "cachedump",
        "description": "This program extracts cached password hashes from a system\u2019s registry.",
        "tool_types": [
            "credential-exploitation"
        ],
        "kill_chain_phases": [
            {
                "kill_chain_name": "mandiant-attack-lifecycle-model",
                "phase_name": "escalate-privileges"
            }
        ]
    }
    ```
  - MISP
    ```json
    {
        "GalaxyCluster": [
            {
                "GalaxyElement": [
                    {
                        "key": "created",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "modified",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "spec_version",
                        "value": "2.1"
                    },
                    {
                        "key": "tool_types",
                        "value": "credential-exploitation"
                    },
                    {
                        "key": "kill_chain",
                        "value": "mandiant-attack-lifecycle-model:escalate-privileges"
                    }
                ],
                "meta": {
                    "created": "2020-10-25T16:22:00Z",
                    "modified": "2020-10-25T16:22:00Z",
                    "spec_version": "2.1",
                    "tool_types": [
                        "credential-exploitation"
                    ],
                    "kill_chain": [
                        "mandiant-attack-lifecycle-model:escalate-privileges"
                    ]
                },
                "default": false,
                "distribution": "0",
                "uuid": "217ddd14-44cd-5366-a5db-3682cec9feb6",
                "value": "cachedump",
                "type": "stix-tool",
                "source": "MISP-Project",
                "description": "This program extracts cached password hashes from a system\u2019s registry."
            }
        ],
        "description": "Tools are legitimate software that can be used by threat actors to perform attacks. Knowing how and when threat actors use such tools can be important for understanding how campaigns are executed. Unlike malware, these tools or software packages are often found on a system and have legitimate purposes for power users, system administrators, network administrators, or even normal users. Clusters imported from STIX Tool objects. Each cluster keeps the STIX version of the object it comes from (2.0, 2.1, ...) in its `spec_version` meta field.",
        "icon": "gavel",
        "name": "STIX Tool",
        "namespace": "stix",
        "type": "stix-tool",
        "uuid": "36a3b415-1f02-47a3-83d5-a6ca374f605b"
    }
    ```

- vulnerability
  - STIX
    ```json
    {
        "type": "vulnerability",
        "spec_version": "2.1",
        "id": "vulnerability--c7cab3fb-0822-43a5-b1ba-c9bab34361a2",
        "created_by_ref": "identity--a0c22599-9e58-4da4-96ac-7051603fa951",
        "created": "2020-10-25T16:22:00.000Z",
        "modified": "2020-10-25T16:22:00.000Z",
        "name": "CVE-2012-0158",
        "description": "Weaponized Microsoft Word document used by admin@338",
        "external_references": [
            {
                "source_name": "cve",
                "external_id": "CVE-2012-0158"
            }
        ]
    }
    ```
  - MISP
    ```json
    {
        "GalaxyCluster": [
            {
                "GalaxyElement": [
                    {
                        "key": "created",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "modified",
                        "value": "2020-10-25T16:22:00Z"
                    },
                    {
                        "key": "spec_version",
                        "value": "2.1"
                    },
                    {
                        "key": "external_id",
                        "value": "CVE-2012-0158"
                    }
                ],
                "meta": {
                    "created": "2020-10-25T16:22:00Z",
                    "modified": "2020-10-25T16:22:00Z",
                    "spec_version": "2.1",
                    "external_id": "CVE-2012-0158"
                },
                "default": false,
                "distribution": "0",
                "uuid": "bb3e1fa5-7ccd-5b9e-b5da-b1981d0b39ac",
                "value": "CVE-2012-0158",
                "type": "stix-vulnerability",
                "source": "MISP-Project",
                "description": "Weaponized Microsoft Word document used by admin@338"
            }
        ],
        "description": "A Vulnerability is a weakness or defect in the requirements, designs, or implementations of the computational logic (e.g., code) found in software and some hardware components (e.g., firmware) that can be directly exploited to negatively impact the confidentiality, integrity, or availability of that system. Clusters imported from STIX Vulnerability objects. Each cluster keeps the STIX version of the object it comes from (2.0, 2.1, ...) in its `spec_version` meta field.",
        "icon": "bug",
        "name": "STIX Vulnerability",
        "namespace": "stix",
        "type": "stix-vulnerability",
        "uuid": "3d4625a2-7942-4c51-9cf0-3a2a6f3df3d6"
    }
    ```


## The other detailed mappings

For more detailed mappings, click on one of the links below:
- [Attributes import from STIX 2.1 mapping](stix21_to_misp_attributes.md)
- [Objects import from STIX 2.1 mapping](stix21_to_misp_objects.md)

([Go back to the main documentation](README.md))
