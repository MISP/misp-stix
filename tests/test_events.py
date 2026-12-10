#!/usr/bin/env python
# -*- coding: utf-8 -*-

from base64 import b64encode
from copy import deepcopy
from pathlib import Path
from uuid import UUID, uuid5

_TEST_UUID = UUID('fbed367b-f0ba-5142-9156-0aededdb39cc')
_TESTFILES_PATH = Path(__file__).parent.resolve() / 'attachment_test_files'

################################################################################
#                           DATA STRUCTURES EXAMPLES                           #
################################################################################

_BASE_EVENT = {
    "Event": {
        "uuid": "a6ef17d6-91cb-4a05-b10b-2f045daf874c",
        "info": "MISP-STIX-Converter test event",
        "date": "2020-10-25",
        "timestamp": "1603642920",
        "Org": {
            "name": "MISP-Project",
            "uuid": "a0c22599-9e58-4da4-96ac-7051603fa951"
        },
        "Orgc": {
            "name": "MISP-Project",
            "uuid": "a0c22599-9e58-4da4-96ac-7051603fa951"
        },
        "Attribute": [],
        "Object": [],
        "Galaxy": [],
        "Tag": []
    }
}

_EVENT_FOR_ESCAPING_TESTS = {
    "Event": {
        "uuid": "a6ef17d6-91cb-4a05-b10b-2f045daf874c",
        "info": "MISP-STIX-Converter test event",
        "date": "2020-10-25",
        "timestamp": "1603642920",
        "Org": {
            "name": "MISP-Project",
            "uuid": "a0c22599-9e58-4da4-96ac-7051603fa951"
        },
        "Orgc": {
            "name": "MISP-Project",
            "uuid": "a0c22599-9e58-4da4-96ac-7051603fa951"
        },
        "Attribute": [
            {
                "uuid": "6879f5f7-f7c7-442d-a454-673b49af2685",
                "type": "AS",
                "category": "Network activity",
                "timestamp": "1603642920",
                "value": "AS174'",
                "to_ids": True
            },
            {
                "uuid": "38ade645-78f0-43c4-bc84-9ddebf27049a",
                "type": "attachment",
                "category": "Payload delivery",
                "value": "attachment.test",
                "data": "ZWNobyAiREFOR0VST1VTIE'1BTFdBUkUiIAoK",
                "timestamp": "1603642920",
                "to_ids": True
            },
            {
                "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
                "type": "domain",
                "category": "Network activity",
                "value": "broken.circl's.domain",
                "timestamp": "1603642920",
                "comment": "Domain test attribute",
                "to_ids": True
            },
            {
                "uuid": "3a51a1a7-81b6-49cc-84c2-c364f1dbd8ec",
                "type": "domain|ip",
                "category": "Network activity",
                "value": "circl's.wrong.domain|149.13.33.14",
                "timestamp": "1603642920",
                "comment": "Domain|ip test attribute",
                "to_ids": True
            },
            {
                "uuid": "304aa49b-ab4b-4578-ab0f-85a12fa008dc",
                "type": "email",
                "category": "Payload delivery",
                "value": "address'@email.test",
                "timestamp": "1603642920",
                'to_ids': True
            },
            {
                "uuid": "e8166fc1-4c84-4a4b-954b-269bcb2f0568",
                "type": "email-attachment",
                "category": "Payload delivery",
                "value": "email's attachment.test",
                "timestamp": "1603642920",
                "comment": "Email attachment test attribute",
                "to_ids": True
            },
            {
                "uuid": "98c5c016-5823-4b2b-968d-eb5e6dfae12e",
                "type": "email-body",
                "category": "Payload delivery",
                "value": "Email's test",
                "timestamp": "1603642920",
                "to_ids": True
            },
            {
                "uuid": "6734bcd2-0c3f-4da3-9c56-b518339a1522",
                "type": "email-dst",
                "category": "Payload delivery",
                "value": "dst'@email.test",
                "timestamp": "1603642920",
                "comment": "Destination email address test attribute",
                "to_ids": True
            },
            {
                "uuid": "978aa19d-c7ef-477a-8f26-a424e4fbbb54",
                "type": "email-header",
                "category": "Payload delivery",
                "value": 'from mail.example.com ("198.51.100.3") by smtp.gmail.com',
                "timestamp": "1603642920",
                "to_ids": True
            },
            {
                "uuid": "94a2b00f-bec3-4f8a-bea4-e4ccf0de776f",
                "type": "email-reply-to",
                "category": "Payload delivery",
                "value": "reply-to'@email.test",
                "timestamp": "1603642920",
                "to_ids": True
            },
            {
                "uuid": "8f121697-d112-4742-b5a2-2e1d711c4af5",
                "type": "email-src",
                "category": "Payload delivery",
                "value": "src'@email.test",
                "timestamp": "1603642920",
                "comment": "Source email address test attribute",
                "to_ids": True
            },
            {
                "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
                "type": "email-subject",
                "category": "Payload delivery",
                "value": "Email's Subject",
                "timestamp": "1603642920",
                "to_ids": True
            },
            {
                "uuid": "f09d8496-e2ba-4250-878a-bec9b85c7e96",
                "type": "email-x-mailer",
                "category": "Payload delivery",
                "value": "Email's X-Mailer",
                "timestamp": "1603642920",
                "to_ids": True
            },
            {
                "uuid": "f037ccb0-195b-4270-bc3d-9b55caf9d0bf",
                "type": "filename",
                "category": "Payload delivery",
                "value": "File's name.test",
                "timestamp": "1603642920",
                "comment": "Filename test attribute",
                "to_ids": True
            },
            {
                "uuid": "0a8d5fe9-8265-41eb-8672-7119d87148a4",
                "type": "md5",
                "category": "Payload delivery",
                "value": '"b2a5abfeef9e36964281a31e17b57c97"',
                "timestamp": "1603642920",
                "comment": "MD5 test attribute",
                "to_ids": True
            },
            {
                "uuid": "9701e31a-b461-49d2-a18c-05bd18ecac8c",
                "type": "filename|md5",
                "category": "Payload delivery",
                "value": "File's name.test|b2a5abfeef9e36964281a31e17b57c97",
                "timestamp": "1603642920",
                "comment": "Filename | MD5 test attribute",
                "to_ids": True
            },
            {
                "uuid": "ee9da65d-1179-46a6-85ff-588f46f6b909",
                "type": "hostname",
                "category": "Network activity",
                "value": "circl's.wrong.hostname",
                "timestamp": "1603642920",
                "comment": "Hostname test attribute",
                "to_ids": True
            },
            {
                "uuid": "7ad6e3c2-a687-4101-b427-ea2b3860c518",
                "type": "hostname|port",
                "category": "Network activity",
                "value": "'circl.lu'|8443",
                "timestamp": "1603642920",
                "comment": "Hostname|port test attribute",
                "to_ids": True
            },
            {
                "uuid": "989e1c92-ba53-4071-9faa-4db909cb84bb",
                "type": "http-method",
                "category": "Network activity",
                "value": '"POST"',
                "timestamp": "1603642920",
                "to_ids": True
            },
            {
                "uuid": "d706e432-149e-4074-b62d-6f78cb69c335",
                "type": "ip-src",
                "category": "Network activity",
                "value": '"1.2.3.4"',
                "to_ids": True,
                "timestamp": "1603642920",
                "comment": "Source IP test attribute"
            },
            {
                "uuid": "e80260cb-1db4-4f73-8a71-9f0032682fee",
                "type": "ip-src|port",
                "category": "Network activity",
                "value": "'1.2.3.4'|1234",
                "to_ids": True,
                "timestamp": "1603642920",
                "comment": "Source IP | Port test attribute"
            },
            {
                "uuid": "99d23a7d-48d0-4f9a-b7b5-b90ebda9fd31",
                "type": "mac-address",
                "category": "Payload delivery",
                "value": "'12:34:56:78:90:AB'",
                "timestamp": "1603642920",
                "to_ids": True
            },
            {
                "uuid": "2ea3a395-6b9f-4927-bc85-b33310f0b1bf",
                "type": "malware-sample",
                "category": "Payload delivery",
                "value": "'oui'.txt|8764605c6f388c89096b534d33565802",
                "to_ids": True,
                "timestamp": "1603642920",
                "comment": "Malware Sample test attribute"
            },
            {
                "uuid": "0c4fa6dc-7476-4712-b84a-5ecc5075f930",
                "type": "mutex",
                "category": "Artifacts dropped",
                "value": "Mutex'Test",
                "to_ids": True,
                "timestamp": "1603642920",
                "comment": "Mutex test attribute"
            },
            {
                "uuid": "3d6a260e-9eb3-47c9-b631-c71a2911eb35",
                "type": "port",
                "category": "Network activity",
                "value": "'8443'",
                "timestamp": "1603642920",
                "to_ids": True
            },
            {
                "uuid": "2728a5a4-3a66-45fc-86b4-f57fd51b3f5a",
                "type": "regkey",
                "category": "Persistence mechanism",
                "value": "'HKLM\Software\mthjk'",
                "to_ids": True,
                "timestamp": "1603642920",
                "comment": "Regkey test attribute"
            },
            {
                "uuid": "a0ee745a-cb8f-440f-a295-181109aafec4",
                "type": "regkey|value",
                "category": "Persistence mechanism",
                "value": "'HKLM\Software\mthjk'|%DATA%\\1234567890",
                "to_ids": True,
                "timestamp": "1603642920",
                "comment": "Regkey | value test attribute"
            },
            {
                "uuid": "dd5aaa8b-60ca-411e-a5d2-aae772732705",
                "type": "size-in-bytes",
                "value": "'1234'",
                "category": "Other",
                "timestamp": "1603642920",
                "to_ids": True
            },
            {
                "uuid": "2ed3314c-1253-4841-ace9-188313fcefe2",
                "type": "url",
                "category": "Network activity",
                "value": "'https://misp-project.org/download/'",
                "to_ids": True,
                "timestamp": "1603642920",
                "comment": "URL test attribute"
            },
            {
                "uuid": "09fa6628-1bef-40e1-8a63-fca80229b15c",
                "type": "user-agent",
                "category": "Network activity",
                "value": '"Mozilla Firefox"',
                "timestamp": "1603642920",
                "comment": "User-agent test attribute",
                "to_ids": True
            },
            {
                "uuid": "4e47891d-8d57-4e7f-9d5e-e3bfada58228",
                "type": "x509-fingerprint-md5",
                "category": "Payload delivery",
                "value": "'8764605c6f388c89096b534d33565802'",
                "to_ids": True,
                "timestamp": "1603642920",
                "comment": "X509 MD5 fingerprint test attribute"
            }
        ],
        "Object": [
            {
                "name": "asn",
                "meta-category": "network",
                "description": "Autonomous system object describing an autonomous system",
                "uuid": "5b23c82b-6508-4bdc-b580-045b0a00020f",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "type": "AS",
                        "object_relation": "asn",
                        "value": "AS66642",
                        "to_ids": True
                    },
                    {
                        "type": "text",
                        "object_relation": "description",
                        "value": "Test's AS"
                    }
                ]
            },
            {
                "name": "credential",
                "meta-category": "misc",
                "description": "Credential describes one or more credential(s)",
                "uuid": "5b1f9378-46d4-494b-a4c1-044e0a00020f",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "type": "text",
                        "object_relation": "text",
                        "value": "MISP's credentials"
                    },
                    {
                        "type": "text",
                        "object_relation": "username",
                        "value": "misp",
                        "to_ids": True
                    }
                ]
            },
            {
                "name": "domain-ip",
                "meta-category": "network",
                "description": "A domain and IP address seen as a tuple",
                "uuid": "dc624447-684a-488f-9e16-f78f717d8efd",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "uuid": "63fa4060-98d3-4768-b18d-cfbc52f2d0ff",
                        "type": "domain",
                        "object_relation": "domain",
                        "value": "wrong.circl's.domain",
                        "to_ids": True
                    },
                    {
                        "uuid": "fcbaf339-615a-409c-915f-034420dc90ca",
                        "type": "ip-dst",
                        "object_relation": "ip",
                        "value": "149.33.33.44"
                    },
                ]
            },
            {
                "name": "email",
                "meta-category": "network",
                "description": "Email object describing an email with meta-information",
                "uuid": "5e396622-2a54-4c8d-b61d-159da964451a",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
                        "type": "email-src",
                        "object_relation": "from",
                        "value": "donald.duck@disney.com",
                        "to_ids": True
                    },
                    {
                        "uuid": "3766d98d-d162-44d4-bc48-9518a2e48898",
                        "type": "email-src-display-name",
                        "object_relation": "from-display-name",
                        "value": 'The "Duck"'
                    },
                    {
                        "uuid": "aebfd1b3-24bc-4da5-8e74-32cb669b8e46",
                        "type": "email-dst",
                        "object_relation": "to",
                        "value": "jdoe@random.org"
                    },
                    {
                        "uuid": "3a93a3ef-fd04-4ce5-98f5-f53609b39b82",
                        "type": "email-dst-display-name",
                        "object_relation": "to-display-name",
                        "value": "John Doe'"
                    }
                ]
            },
            {
                "name": "file",
                "meta-category": "file",
                "description": "File object describing a file with meta-information",
                "uuid": "5e384ae7-672c-4250-9cda-3b4da964451a",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "type": "filename",
                        "object_relation": "filename",
                        "value": 'My Little "Poney".jpg',
                        "to_ids": True
                    },
                    {
                        "type": "size-in-bytes",
                        "object_relation": "size-in-bytes",
                        "value": "12345"
                    }
                ]
            },
            {
                "name": "ip-port",
                "meta-category": "network",
                "description": "An IP address (or domain) and a port",
                "uuid": "5ac47edc-31e4-4402-a7b6-040d0a00020f",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
                        "type": "ip-dst",
                        "object_relation": "ip",
                        "value": "149.33.33.44",
                        "to_ids": True
                    },
                    {
                        "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
                        "type": "port",
                        "object_relation": "dst-port",
                        "value": "443"
                    },
                    {
                        "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
                        "type": "domain",
                        "object_relation": "domain",
                        "value": "wrong.circl's.domain"
                    }
                ]
            },
            {
                "name": "mutex",
                "meta-category": "misc",
                "description": "Object to describe mutual exclusion locks (mutex) as seen in memory or computer program",
                "uuid": "b0f55591-6a63-4fbd-a169-064e64738d95",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "type": "text",
                        "object_relation": "name",
                        "value": 'The "Mutex"',
                        "to_ids": True
                    },
                    {
                        "type": "text",
                        "object_relation": "description",
                        "value": "John Doe's mutex"
                    }
                ]
            },
            {
                "name": "network-connection",
                "meta-category": "network",
                "description": "A local or remote network connection",
                "uuid": "5afacc53-c0b0-4825-a6ee-03c80a00020f",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
                        "type": "ip-src",
                        "object_relation": "ip-src",
                        "value": '"1.2.3.4"',
                        "to_ids": True
                    },
                    {
                        "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
                        "type": "ip-dst",
                        "object_relation": "ip-dst",
                        "value": "'5.6.7.8'"
                    }
                ]
            },
            {
                "name": "network-socket",
                "meta-category": "network",
                "description": "Network socket object describes a local or remote network connections based on the socket data structure",
                "uuid": "5afb3223-0988-4ef1-a920-02070a00020f",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
                        "type": "ip-dst",
                        "object_relation": "ip-dst",
                        "value": "5.6.7.8",
                        "to_ids": True
                    },
                    {
                        "uuid": "f2259650-bc33-4b64-a3a8-a324aa7ea6bb",
                        "type": "hostname",
                        "object_relation": "hostname-dst",
                        "value": "wrong.circl's.hostname"
                    }
                ]
            },
            {
                "name": "pe",
                "meta-category": "file",
                "description": "Object describing a Portable Executable",
                "uuid": "2183705f-e8d6-4c08-a820-5b56a1303bb1",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "type": "text",
                        "object_relation": "type",
                        "value": "exe"
                    },
                    {
                        "type": "filename",
                        "object_relation": "original-filename",
                        "value": 'The "PuTTy"',
                        "to_ids": True
                    },
                    {
                        "type": "text",
                        "object_relation": "file-description",
                        "value": "John Doe's favorite SSH client"
                    }
                ],
                "ObjectReference": [
                    {
                        "uuid": uuid5(_TEST_UUID, "68bd413b-5392-4239-93a9-e574fb80af8c").__str__(),
                        "object_uuid": "2183705f-e8d6-4c08-a820-5b56a1303bb1",
                        "referenced_uuid": "68bd413b-5392-4239-93a9-e574fb80af8c",
                        "relationship_type": "includes",
                        "Object": {
                            "uuid": "68bd413b-5392-4239-93a9-e574fb80af8c",
                            "name": "pe-section",
                            "meta-category": "file"
                        }
                    }
                ]
            },
            {
                "name": "pe-section",
                "meta-category": "file",
                "description": "Object describing a section of a Portable Executable",
                "uuid": "68bd413b-5392-4239-93a9-e574fb80af8c",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "type": "text",
                        "object_relation": "name",
                        "value": "PE's first section"
                    }
                ]
            },
            {
                "name": "process",
                "meta-category": "misc",
                "description": "Object describing a system process.",
                "uuid": "5e39776a-b284-40b3-8079-22fea964451a",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
                        "type": "text",
                        "object_relation": "pid",
                        "value": "2510",
                        "to_ids": True
                    },
                    {
                        "uuid": "94a2b00f-bec3-4f8a-bea4-e4ccf0de776f",
                        "type": "text",
                        "object_relation": "name",
                        "value": "Jonh's Process"
                    }
                ]
            },
            {
                "name": "registry-key",
                "meta-category": "file",
                "description": "Registry key object describing a Windows registry key",
                "uuid": "5ac3379c-3e74-44ba-9160-04120a00020f",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "type": "regkey",
                        "object_relation": "key",
                        "value": "hkey_local_machine\\system\\bar\\foo",
                        "to_ids": True
                    },
                    {
                        "type": "text",
                        "object_relation": "name",
                        "value": "Registry's Name"
                    }
                ]
            },
            {
                "name": "url",
                "meta-category": "network",
                "description": "url object describes an url along with its normalized field",
                "uuid": "5ac347ca-dac4-4562-9775-04120a00020f",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
                        "type": "url",
                        "object_relation": "url",
                        "value": "https://www.wrong.circl's.url",
                        "to_ids": True
                    },
                    {
                        "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
                        "type": "domain",
                        "object_relation": "domain",
                        "value": "circl.lu"
                    }
                ]
            },
            {
                "name": "user-account",
                "meta-category": "misc",
                "description": "Object describing an user account",
                "uuid": "5d234f25-539c-4d12-bf93-2c46a964451a",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "type": "text",
                        "object_relation": "user-id",
                        "value": "iglocska",
                        "to_ids": True
                    },
                    {
                        "type": "text",
                        "object_relation": "display-name",
                        "value": "Cod'Monkey"
                    },
                    {
                        "type": "text",
                        "object_relation": "password",
                        "value": "P4ssw0rd1234!"
                    }
                ]
            },
            {
                "name": "x509",
                "meta-category": "network",
                "description": "x509 object describing a X.509 certificate",
                "uuid": "5ac3444e-145c-4749-8467-02550a00020f",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "type": "text",
                        "object_relation": "issuer",
                        "value": "Issuer's Name"
                    },
                    {
                        "type": "text",
                        "object_relation": "serial-number",
                        "value": "1234567890",
                        "to_ids": True
                    },
                    {
                        "type": "x509-fingerprint-md5",
                        "object_relation": "x509-fingerprint-md5",
                        "value": "b2a5abfeef9e36964281a31e17b57c97"
                    }
                ]
            }
        ]
    }
}

_TEST_EVENT_REPORT = {
    "Attribute": [
        {
            "type": "ip-src",
            "category": "Network activity",
            "to_ids": True,
            "uuid": "f9b286a9-3ed6-4ace-a60c-a5fe6529a783",
            "timestamp": "1603642920",
            "value": "8.8.8.8"
        },
        {
            "type": "attachment",
            "category": "Payload delivery",
            "to_ids": False,
            "uuid": "f715be9f-845f-4d8c-8dce-852b353b3488",
            "timestamp": "1603642920",
            "value": "google_screenshot.png"
        }
    ],
    "Object": [
        {
            "name": "domain-ip",
            "meta-category": "network",
            "description": "A domain/hostname and IP address seen as a tuple in a specific time frame.",
            "uuid": "f91abf56-b017-462a-849f-d03ae0187498",
            "timestamp": "1603642920",
            "Attribute": [
                {
                    "type": "domain",
                    "category": "Network activity",
                    "object_relation": "domain",
                    "to_ids": True,
                    "uuid": "07a4c4aa-7380-44b5-82d4-06628ee3afba",
                    "timestamp": "1603642920",
                    "value": "google.com"
                },
                {
                    "type": "ip-dst",
                    "category": "Network activity",
                    "object_relation": "ip",
                    "to_ids": True,
                    "uuid": "7ef43014-e2d6-4a13-b8fd-129fe4009310",
                    "timestamp": "1603642920",
                    "value": "8.8.8.8"
                }
            ]
        }
    ],
    "EventReport": [
        {
            "uuid": "0d8fdacd-5ed2-42ca-a286-d4880b198827",
            "name": "EventReport Test",
            "content": "This Event showcases a @[object](f91abf56-b017-462a-849f-d03ae0187498) MISP Object with its @[attribute](7ef43014-e2d6-4a13-b8fd-129fe4009310) value (also reported in a single attribute @[attribute](f9b286a9-3ed6-4ace-a60c-a5fe6529a783)) and the corresponding @[attribute](07a4c4aa-7380-44b5-82d4-06628ee3afba).\r\n\r\nThe event is also illustrated with the screenshot picturing the case we have here: @![attribute](f715be9f-845f-4d8c-8dce-852b353b3488)\r\n\r\n",
            "timestamp": "1603642920"
        }
    ]
}

_TEST_EVENT_WITH_ANALYST_DATA = {
    "Attribute": [
        {
            "type": "ip-src",
            "category": "Network activity",
            "to_ids": True,
            "uuid": "f7ef1b4a-964a-4a69-9e21-808f85c56238",
            "timestamp": "1603642920",
            "value": "194.78.89.250",
            "Opinion": [
                {
                    "uuid": "e6039f2f-d705-41d0-859d-89845546cd7b",
                    "authors": "opinion@foo.bar",
                    "created": "2024-06-12 12:49:45",
                    "modified": "2024-06-12 12:51:41",
                    "opinion": "100",
                    "comment": "Fully agree with the malicious nature of the IP"
                }
            ]
        },
        {
            "type": "ip-dst",
            "category": "Network activity",
            "to_ids": False,
            "uuid": "76fd763a-45fb-49a6-a732-64aeedbfd7d4",
            "timestamp": "1603642920",
            "value": "8.8.8.8",
            "Note": [
                {
                    "uuid": "31fc7048-9ede-4db9-a423-ef97670ed4c6",
                    "authors": "opinion@foo.bar",
                    "created": "2024-06-12 12:52:45",
                    "modified": "2024-06-12 12:52:45",
                    "note": "DNS Resolver used to resolve the malicious domain",
                    "language": "en"
                }
            ]
        }
    ],
    "Object": [
        {
            "name": "file",
            "meta-category": "file",
            "description": "File object describing a file with meta-information",
            "uuid": "eb49356e-d709-4e63-b8a2-f8c5cc54f38f",
            "timestamp": "1603642920",
            "Attribute": [
                {
                    "type": "malware-sample",
                    "category": "Payload delivery",
                    "to_ids": True,
                    "uuid": "0054005c-4834-42da-9451-f8b2b22713b0",
                    "timestamp": "1603642920",
                    "object_relation": "malware-sample",
                    "value": "bin.exe|0cdc9b1b45064e6315f83b150c0fc0eb",
                    "Note": [
                        {
                            "uuid": "dc14f700-6822-46bd-9b65-fb2703cf707f",
                            "authors": "john.doe@foo.bar",
                            "created": "2024-06-12 12:51:16",
                            "modified": "2024-06-12 12:51:16",
                            "note": "Should be the Putty agent",
                            "language": "en"
                        }
                    ]
                },
                {
                    "type": "filename",
                    "category": "Payload delivery",
                    "to_ids": False,
                    "uuid": "04cdfd84-0cff-405c-9719-c99c9b985d13",
                    "timestamp": "1603642920",
                    "object_relation": "filename",
                    "value": "bin.exe"
                },
                {
                    "type": "md5",
                    "category": "Payload delivery",
                    "to_ids": True,
                    "uuid": "1e473613-4f55-4d74-a8d7-d86f06d89bb1",
                    "timestamp": "1718102925",
                    "object_relation": "md5",
                    "value": "0cdc9b1b45064e6315f83b150c0fc0eb"
                }
            ],
            "ObjectReference": [
                {
                    "uuid": uuid5(_TEST_UUID, "f7ef1b4a-964a-4a69-9e21-808f85c56238").__str__(),
                    "object_uuid": "eb49356e-d709-4e63-b8a2-f8c5cc54f38f",
                    "referenced_uuid": "f7ef1b4a-964a-4a69-9e21-808f85c56238",
                    "relationship_type": "downloaded-from"
                }
            ],
            "Opinion": [
                {
                    "uuid": "74258748-78f2-4b19-bedc-27ec61b1c5df",
                    "authors": "john.doe@foo.bar",
                    "created": "2024-06-12 12:52:48",
                    "modified": "2024-06-12 12:53:58",
                    "opinion": "50",
                    "comment": "No warning from my antivirus"
                }
            ]
        }
    ],
    "EventReport": [
        {
            "uuid": "44ceb474-6493-48de-b753-bbd0470e0e54",
            "name": "Summary of the case",
            "content": "A victim reported a malicious file @[object](eb49356e-d709-4e63-b8a2-f8c5cc54f38f)\nThis file was downloaded by the victim via the IP @[attribute](60c2c930-d0ab-49b1-986c-3d2ec60ba5ac)",
            "timestamp": "1718105682",
            "Opinion": [
                {
                    "uuid": "0178d298-4e02-4471-a115-8f3e381fe530",
                    "authors": "anonymous@foo.bar",
                    "created": "2024-06-25 11:46:25",
                    "modified": "2024-06-25 11:46:25",
                    "opinion": "75",
                    "comment": "Event though it is a concise report, I agree with it"
                }
            ]
        }
    ],
    "Note": [
        {
            "uuid": "bbd17601-425f-4dd5-82ed-0b18115bee98",
            "authors": "reporter@gfoo.bar",
            "created": "2024-06-25 06:33:45",
            "modified": "2024-06-25 06:33:45",
            "note": "Straight to the point Event",
            "language": "en"
        }
    ]
}

# The uuids misp-galaxy gives the galaxies the STIX 2 import puts the clusters
# of its SDOs in, copied from its galaxy files: MISP matches a galaxy by uuid
# alone, so a cluster sent under any other uuid lands in a galaxy the
# importing organisation owns.
_SHIPPED_GALAXY_UUIDS = {
    'sector': 'e1bb134c-ae4d-11e7-8aa9-f78a37325439',
    'stix-acs-marking': '33226f2b-ecb1-4ac3-a662-d93b18bdaa52',
    'stix-attack-pattern': 'd1be94f4-ab3d-4bf7-872f-80b8a5c5758b',
    'stix-campaign': 'a0769238-f53e-42e8-a758-8c149a1a7301',
    'stix-course-of-action': '2f92a865-5360-47c3-86fb-4d6f63c5f4a2',
    'stix-intrusion-set': 'b5ea1bb1-f53f-4c44-849e-a4f5f596ec38',
    'stix-location': '33ee9adb-8dda-418e-9d8c-e360d32e0d20',
    'stix-malware': '1597092b-11e8-40ce-8570-18a2b7a49f52',
    'stix-threat-actor': '83ed0baa-f215-4447-800c-8623ce144c57',
    'stix-tool': '36a3b415-1f02-47a3-83d5-a6ca374f605b',
    'stix-vulnerability': '3d4625a2-7942-4c51-9cf0-3a2a6f3df3d6',
}

_TEST_ACS_MARKING_GALAXY = {
    "uuid": "3a65884d-005a-4290-8335-cb2d778a83ce",
    "name": "ACS Marking",
    "type": "stix-2.1-acs-marking",
    "description": "Access Control Specification marking",
    "GalaxyCluster": [
        {
            "uuid": "9b8c7d6e-5f4a-4b3c-8d2e-1f0a9b8c7d6e",
            "type": "stix-2.1-acs-marking",
            "value": "ACS marking without meta",
            "description": "ACS marking Galaxy Cluster lacking a meta field"
        }
    ]
}

_TEST_ATTACK_PATTERN_GALAXY = {
    "uuid": "c4e851fa-775f-11e7-8163-b774922098cd",
    "name": "Attack Pattern",
    "type": "mitre-attack-pattern",
    "description": "ATT&CK Tactic",
    "GalaxyCluster": [
        {
            "uuid": "e042a41b-5ecf-4f3a-8f1f-1b528c534772",
            "type": "mitre-attack-pattern",
            "value": "Access Token Manipulation - T1134",
            "description": "Adversaries may modify access tokens to operate under a different user or system security context to perform actions and bypass access controls.",
            "meta": {
                "external_id": "T1134",
                "kill_chain": [
                    "mitre-attack:defense-evasion",
                    "mitre-attack:privilege-escalation"
                ],
                "mitre_platforms": [
                    "Windows"
                ],
                "refs": [
                    "https://attack.mitre.org/techniques/T1134"
                ]
            }
        }
    ]
}

_TEST_COUNTRY_GALAXY = {
    "uuid": "84668357-5a8c-4bdd-9f0f-6b50b2aee4c1",
    "type": "country",
    "name": "Country",
    "description": "Country meta information",
    "GalaxyCluster": [
        {
            "uuid": "84668357-5a8c-4bdd-9f0f-6b50b2535745",
            "type": "country",
            "value": "sweden",
            "description": "Sweden",
            "meta": {
                "Capital": "Stockholm",
                "Continent": "EU",
                "CurrencyCode": "SEK",
                "CurrencyName": "Krona",
                "ISO": "SE",
                "ISO3": "SWE",
                "Languages": "sv-SE,se,sma,fi-SE",
                "Population": "9828655",
                "tld": ".se"
            }
        }
    ]
}

_TEST_COURSE_OF_ACTION_GALAXY = {
    "uuid": "6fcb4472-6de4-11e7-b5f7-37771619e14e",
    "name": "Course of Action",
    "type": "mitre-course-of-action",
    "description": "ATT&CK Mitigation",
    "GalaxyCluster": [
        {
            "uuid": "2497ac92-e751-4391-82c6-1b86e34d0294",
            "type": "mitre-course-of-action",
            "value": "Automated Exfiltration Mitigation - T1020",
            "description": "Identify unnecessary system utilities, scripts, or potentially malicious software that may be used to transfer data outside of a network",
            "meta": {
                "external_id": "T1020",
                "refs": [
                    "http://technet.microsoft.com/en-us/magazine/2008.06.srp.aspx",
                    "http://www.sans.org/reading-room/whitepapers/application/application-whitelisting-panacea-propaganda-33599",
                    "https://apps.nsa.gov/iaarchive/library/ia-guidance/tech-briefs/application-whitelisting-using-microsoft-applocker.cfm",
                    "https://attack.mitre.org/mitigations/T1020",
                    "https://blogs.jpcert.or.jp/en/2016/01/windows-commands-abused-by-attackers.html",
                    "https://technet.microsoft.com/en-us/library/ee791851.aspx"
                ]
            }
        }
    ]
}

_TEST_CUSTOM_ATTACK_PATTERN_GALAXY = {
    "GalaxyCluster": [
        {
            "meta": {
                "external_id": "CAPEC-163",
                "kill_chain": [
                    "mandiant-attack-lifecycle-model:initial-compromise"
                ],
                "synonyms": [
                    "Spear Phishing"
                ]
            },
            "uuid": "ef6eb51e-e601-5d4f-8aad-124c4f5507b0",
            "value": "Spear Phishing Attack Pattern used by admin@338",
            "description": "The preferred attack vector used by admin@338 is spear-phishing emails. Using content that is relevant to the target, these emails are designed to entice the target to open an attachment that contains the malicious PIVY server code."
        }
    ],
    "description": "Attack Patterns are a type of TTP that describe ways that adversaries attempt to compromise targets. Attack Patterns are used to help categorize attacks, generalize specific attacks to the patterns that they follow, and provide detailed information about how attacks are performed.",
    "uuid": "2d018cbb-4236-53c8-aeba-0aa1b51e636e"
}

_TEST_CUSTOM_CAMPAIGN_GALAXY = {
    "GalaxyCluster": [
        {
            "meta": {
                "synonyms": [
                    "Doppelganger"
                ],
                "last_seen": "2020-10-25T16:22:00Z",
                "objective": "manipulation"
            },
            "uuid": "0dd0896b-8834-5025-a4d4-c0f4bbf7d403",
            "value": "RRN",
            "description": "Active since 2008, this campaign mostly targets the financial services industry, though we have also seen activity in the telecom, government, and defense sectors."
        }
    ],
    "description": "A Campaign is a grouping of adversarial behaviors that describes a set of malicious activities or attacks (sometimes called waves) that occur over a period of time against a specific set of targets. Campaigns usually have well defined objectives and may be part of an Intrusion Set.",
    "uuid": "3d29c2ad-cb5a-5173-8ef6-1afd3bd2ed34"
}

_TEST_CUSTOM_COURSE_OF_ACTION_GALAXY = {
    "GalaxyCluster": [
        {
            "meta": {
                "external_id": "T1203",
                "refs": [
                    "https://attack.mitre.org/mitigations/T1203"
                ]
            },
            "uuid": "58334ddd-728f-575a-a0df-b211ef74f679",
            "value": "Exploitation for Client Execution Mitigation",
            "description": "Browser sandboxes can be used to mitigate some of the impact of exploitation, but sandbox escapes may still exist"
        }
    ],
    "description": "A Course of Action is an action taken either to prevent an attack or to respond to an attack that is in progress. It may describe technical, automatable responses (applying patches, reconfiguring firewalls) but can also describe higher level actions like employee training or policy changes.",
    "uuid": "e0b51d22-4971-5444-879c-317f5bfa959e"
}

_TEST_CUSTOM_INTRUSION_SET_GALAXY = {
    "GalaxyCluster": [
        {
            "meta": {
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
            "uuid": "86ddf25a-5c34-52c8-a9c3-07a06f3cc5d3",
            "value": "APT1",
            "description": "APT1 is a single organization of operators that has conducted a cyber espionage campaign against a broad range of victims since at least 2006."
        }
    ],
    "description": "An Intrusion Set is a grouped set of adversarial behaviors and resources with common properties that is believed to be orchestrated by a single organization. An Intrusion Set may capture multiple Campaigns or other activities that are all tied together by shared attributes indicating a commonly known or unknown Threat Actor.",
    "uuid": "7205e3fa-e1eb-5215-a68f-35ab2b4eb87d"
}

_TEST_CUSTOM_LOCATION_GALAXY = {
    "GalaxyCluster": [
        {
            "meta": {
                "administrative_area": "US-DC",
                "country": "US"
            },
            "uuid": "4a8023c8-fba6-54e8-b81e-37d515a7617c",
            "value": "District of Columbia",
            "type": "stix-2.1-location",
            "description": "District of columbia"
        }
    ],
    "description": "A Location represents a geographic location. The location may be described as any, some or all of the following: region (e.g., North America), civic address (e.g. New York, US), latitude and longitude.",
    "uuid": "4f858bdf-8213-5d43-999b-d22c2074983d",
    "type": "stix-2.1-location",
    "name": "STIX 2.1 Location"
}

_TEST_CUSTOM_MALWARE_GALAXY = {
    "GalaxyCluster": [
        {
            "uuid": "d7ec91c0-e001-5992-9258-b0147fc71014",
            "value": "MANITSME",
            "description": "This malware will beacon out at random intervals to the remote attacker. The attacker can run programs, execute arbitrary commands, and easily upload and download files."
        }
    ],
    "description": "Malware is a type of TTP that represents malicious code. It generally refers to a program that is inserted into a system, usually covertly. The intent is to compromise the confidentiality, integrity, or availability of the victim's data, applications, or operating system (OS) or otherwise annoy or disrupt the victim.",
    "uuid": "5de9a83d-06f0-532b-bcf6-54eaf4db61c8"
}

_TEST_CUSTOM_THREAT_ACTOR_GALAXY = {
    "GalaxyCluster": [
        {
            "meta": {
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
                ]
            },
            "uuid": "68f82328-1545-54eb-9f75-bfc6967c172c",
            "value": "Ugly Gorilla",
            "description": "Ugly gorilla"
        }
    ],
    "description": "Threat Actors are actual individuals, groups, or organizations believed to be operating with malicious intent. A Threat Actor is not an Intrusion Set but may support or be affiliated with various Intrusion Sets, groups, or organizations over time.",
    "uuid": "69073dcd-d569-5589-81a0-e1a36ec7c3f0"
}

_TEST_CUSTOM_TOOL_GALAXY = {
    "GalaxyCluster": [
        {
            "meta": {
                "tool_version": "2.1.0",
                "refs": [
                    "http://www.foofus.net/fizzgig/fgdump/"
                ],
                "kill_chain": [
                    "mandiant-attack-lifecycle-model:escalate-privileges"
                ]
            },
            "uuid": "8ad88bfb-1172-5149-8f15-10ef14fa5868",
            "value": "fgdump",
            "description": "Windows password hash dumper"
        }
    ],
    "description": "Tools are legitimate software that can be used by threat actors to perform attacks. Knowing how and when threat actors use such tools can be important for understanding how campaigns are executed. Unlike malware, these tools or software packages are often found on a system and have legitimate purposes for power users, system administrators, network administrators, or even normal users.",
    "uuid": "77e81218-13f5-537a-acfa-caf14fbe1810"
}

_TEST_CUSTOM_VULNERABILITY_GALAXY = {
    "GalaxyCluster": [
        {
            "meta": {
                "external_id": "CVE-2009-4324"
            },
            "uuid": "548bae32-76f7-5cbe-8154-df9ac92b29f5",
            "value": "CVE-2009-4324",
            "description": "Adobe acrobat PDF's used by admin@338"
        }
    ],
    "description": "A Vulnerability is a weakness or defect in the requirements, designs, or implementations of the computational logic (e.g., code) found in software and some hardware components (e.g., firmware) that can be directly exploited to negatively impact the confidentiality, integrity, or availability of that system.",
    "uuid": "90ec1934-1ab3-5f62-a526-53a5f7f61b90"
}

_TEST_INTRUSION_SET_GALAXY = {
    "uuid": "1023f364-7831-11e7-8318-43b5531983ab",
    "name": "Intrusion Set",
    "type": "mitre-intrusion-set",
    "description": "Name of ATT&CK Group",
    "GalaxyCluster": [
        {
            "uuid": "d6e88e18-81e8-4709-82d8-973095da1e70",
            "type": "mitre-intrusion-set",
            "value": "APT16 - G0023",
            "description": "APT16 is a China-based threat group that has launched spearphishing campaigns targeting Japanese and Taiwanese organizations.",
            "meta": {
                "external_id": "G0023",
                "refs": [
                    "https://attack.mitre.org/groups/G0023",
                    "https://www.fireeye.com/blog/threat-research/2015/12/the-eps-awakens-part-two.html"
                ],
                "synonyms": [
                    "APT16"
                ]
            }
        }
    ]
}

_TEST_MALWARE_GALAXY = {
    "uuid": "d752161c-78f6-11e7-a0ea-bfa79b407ce4",
    "name": "Malware",
    "type": "mitre-malware",
    "description": "Name of ATT&CK software",
    "GalaxyCluster": [
        {
            "uuid": "b8eb28e4-48a6-40ae-951a-328714f75eda",
            "type": "mitre-malware",
            "value": "BISCUIT - S0017",
            "description": "BISCUIT is a backdoor that has been used by APT1 since as early as 2007.",
            "meta": {
                "external_id": "S0017",
                "mitre_platforms": [
                    "Windows"
                ],
                "refs": [
                    "https://attack.mitre.org/software/S0017",
                    "https://www.fireeye.com/content/dam/fireeye-www/services/pdfs/mandiant-apt1-report-appendix.zip",
                    "https://www.fireeye.com/content/dam/fireeye-www/services/pdfs/mandiant-apt1-report.pdf"
                ],
                "synonyms": [
                    "BISCUIT"
                ]
            }
        }
    ]
}

_TEST_REGION_GALAXY = {
    "uuid": "d151a79a-e029-11e9-9409-f3e0cf3d93aa",
    "name": "Regions UN M49",
    "type": "region",
    "description": "Regions based on UN M49",
    "GalaxyCluster": [
        {
            "uuid": "f93cb275-0366-4ecc-abf0-a17928d1e177",
            "type": "region",
            "value": "154 - Northern Europe",
            "description": "Nothern Europe",
            "meta": {
                "subregion": [
                    "830 - Channel Islands",
                    "248 - Åland Islands",
                    "208 - Denmark",
                    "233 - Estonia",
                    "234 - Faroe Islands",
                    "246 - Finland",
                    "352 - Iceland",
                    "372 - Ireland",
                    "833 - Isle of Man",
                    "428 - Latvia",
                    "440 - Lithuania",
                    "578 - Norway",
                    "744 - Svalbard and Jan Mayen Islands",
                    "752 - Sweden",
                    "826 - United Kingdom of Great Britain and Northern Ireland"
                ]
            }
        }
    ]
}

_TEST_MALFORMED_REGION_GALAXY = {
    "uuid": "d151a79a-e029-11e9-9409-f3e0cf3d93bb",
    "name": "Regions UN M49",
    "type": "region",
    "description": "Regions based on UN M49",
    "GalaxyCluster": [
        {
            "uuid": "f93cb275-0366-4ecc-abf0-a17928d1e188",
            "type": "region",
            "value": "Antarctica",
            "description": "Antarctica",
            "meta": {}
        }
    ]
}

_TEST_SECTOR_GALAXY = {
    "uuid": "e1bb134c-ae4d-11e7-8aa9-f78a37325439",
    "name": "Sector",
    "type": "sector",
    "description": "Activity sectors",
    "GalaxyCluster": [
        {
            "uuid": "75597b7f-54e8-4f14-88c9-e81485ece483",
            "type": "sector",
            "value": "IT - Security"
        }
    ]
}

_TEST_TEA_MATRIX_GALAXY = {
    "uuid": "c5f2dfb4-21a1-42d8-a452-1d3c36a204ff",
    "name": "Tea Matrix",
    "type": "tea-matrix",
    "description": "Tea Matrix",
    "GalaxyCluster": [
        {
            "uuid": "24430dc6-9c27-4b3c-a5e7-6dda478fffa0",
            "type": "tea-matrix",
            "value": "Milk in tea",
            "description": "Milk in tea",
            "relationship_type": "ennemy-of",
            "meta": {
                "Odd Key (1)": ["odd value"],
                "kept-Case_ok": ["kept value"]
            }
        }
    ]
}

_TEST_THREAT_ACTOR_GALAXY = {
    "uuid": "698774c7-8022-42c4-917f-8d6e4f06ada3",
    "name": "Threat Actor",
    "type": "threat-actor",
    "description": "Threat actors are characteristics of malicious actors.",
    "GalaxyCluster": [
        {
            "uuid": "11e17436-6ede-4733-8547-4ce0254ea19e",
            "type": "threat-actor",
            "value": "Cutting Kitten",
            "description": "These convincing profiles form a self-referenced network of seemingly established LinkedIn users.",
            "meta": {
                "cfr-type-of-incident": [
                    "Denial of service"
                ],
                "synonyms": [
                    "Ghambar"
                ]
            }
        }
    ]
}

_TEST_TOOL_GALAXY = {
    "uuid": "d5cbd1a2-78f6-11e7-a833-7b9bccca9649",
    "name": "Tool",
    "type": "mitre-tool",
    "description": "Name of ATT&CK software",
    "GalaxyCluster": [
        {
            "uuid": "bba595da-b73a-4354-aa6c-224d4de7cb4e",
            "type": "mitre-tool",
            "value": "cmd - S0106",
            "description": "cmd is the Windows command-line interpreter that can be used to interact with systems and execute other processes and utilities.",
            "meta": {
                "external_id": "S0106",
                "mitre_platforms": [
                    "Windows"
                ],
                "refs": [
                    "https://attack.mitre.org/software/S0106",
                    "https://technet.microsoft.com/en-us/library/bb490880.aspx",
                    "https://technet.microsoft.com/en-us/library/bb490886.aspx",
                    "https://technet.microsoft.com/en-us/library/cc755121.aspx",
                    "https://technet.microsoft.com/en-us/library/cc771049.aspx"
                ],
                "synonyms": [
                    "cmd",
                    "cmd.exe"
                ]
            }
        }
    ]
}

_TEST_VULNERABILITY_GALAXY = {
    "uuid": "fda8c7c2-f45a-11e7-9713-e75dac0492df",
    "name": "Branded Vulnerability",
    "type": "branded-vulnerability",
    "description": "List of known vulnerabilities and exploits",
    "GalaxyCluster": [
        {
            "uuid": "a1640081-aa8d-4070-84b2-d23e2ae82799",
            "type": "branded-vulnerability",
            "value": "Ghost",
            "description": "The GHOST vulnerability is a serious weakness in the Linux glibc library.",
            "meta": {
                "aliases": [
                    "CVE-2015-0235"
                ]
            }
        }
    ]
}

_TEST_ACCOUNT_OBJECTS = [
    {
        "name": "gitlab-user",
        "description": "GitLab user. Gitlab.com user or self-hosted GitLab instance",
        "meta-category": "misc",
        "uuid": "20a39ad0-e8e1-4917-9fb8-40fecc4d0e7b",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "type": "text",
                "object_relation": "id",
                "value": "1234567890"
            },
            {
                "type": "text",
                "object_relation": "name",
                "value": "John Doe"
            },
            {
                "type": "text",
                "object_relation": "username",
                "value": "j0hnd0e"
            }
        ]
    },
    {
        "name": "telegram-account",
        "description": "Information related to a telegram account",
        "meta-category": "misc",
        "uuid": "7ecc4537-89cd-4f17-8027-6e0f70710c53",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "type": "text",
                "object_relation": "id",
                "value": "1234567890"
            },
            {
                "type": "text",
                "object_relation": "username",
                "value": "T3l3gr4mUs3r"
            },
            {
                "type": "text",
                "object_relation": "phone",
                "value": "0112233445"
            },
            {
                "type": "text",
                "object_relation": "phone",
                "value": "0556677889"
            }
        ]
    }
]

_TEST_ACCOUNT_WITH_ATTACHMENT_OBJECTS = [
    {
        "name": "facebook-account",
        "description": "Facebook account.",
        "meta-category": "misc",
        "uuid": "7d8ac653-b65c-42a6-8420-ddc71d65f50d",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "type": "text",
                "object_relation": "account-id",
                "value": "1392781243"
            },
            {
                "type": "text",
                "object_relation": "account-name",
                "value": "octocat"
            },
            {
                "type": "link",
                "object_relation": "link",
                "value": "https://facebook.com/octocat"
            },
            {
                "type": "attachment",
                "object_relation": "user-avatar",
                "value": "octocat.png"
            }
        ]
    },
    {
        "name": "github-user",
        "description": "GitHub user",
        "meta-category": "misc",
        "uuid": "5177abbd-c437-4acb-9173-eee371ad24da",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "type": "text",
                "object_relation": "id",
                "value": "1"
            },
            {
                "type": "github-username",
                "object_relation": "username",
                "value": "octocat"
            },
            {
                "type": "text",
                "object_relation": "user-fullname",
                "value": "Octo Cat"
            },
            {
                "type": "github-organisation",
                "object_relation": "organisation",
                "value": "GitHub"
            },
            {
                "type": "attachment",
                "object_relation": "profile-image",
                "value": "octocat.png"
            }
        ]
    },
    {
        "name": "parler-account",
        "description": "Parler account.",
        "meta-category": "misc",
        "uuid": "7b0698a0-209a-4da0-a5c5-cfc4734f3af2",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "type": "text",
                "object_relation": "account-id",
                "value": "42"
            },
            {
                "type": "text",
                "object_relation": "account-name",
                "value": "ParlerOctocat"
            },
            {
                "type": "boolean",
                "object_relation": "human",
                "value": False
            },
            {
                "type": "attachment",
                "object_relation": "profile-photo",
                "value": "octocat.png"
            }
        ]
    },
    {
        "name": "reddit-account",
        "description": "Reddit account.",
        "meta-category": "misc",
        "uuid": "43d3eff0-fabc-4663-9493-fad3a1eed0d5",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "type": "text",
                "object_relation": "account-id",
                "value": "666"
            },
            {
                "type": "text",
                "object_relation": "account-name",
                "value": "RedditOctocat"
            },
            {
                "type": "text",
                "object_relation": "description",
                "value": "Reddit account of the OctoCat"
            },
            {
                "type": "attachment",
                "object_relation": "account-avatar",
                "value": "octocat.png"
            }
        ]
    },
    {
        "name": "twitter-account",
        "description": "Twitter account.",
        "meta-category": "misc",
        "uuid": "6baef273-d2c3-4ef1-8a93-d2cf552e7bfb",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "type": "text",
                "object_relation": "id",
                "value": "1357111317"
            },
            {
                "type": "text",
                "object_relation": "name",
                "value": "octocat"
            },
            {
                "type": "text",
                "object_relation": "displayed-name",
                "value": "Octo Cat"
            },
            {
                "type": "text",
                "object_relation": "followers",
                "value": "666"
            },
            {
                "type": "attachment",
                "object_relation": "profile-image",
                "value": "octocat.png"
            }
        ]
    }
]

_TEST_ANDROID_APP_OBJECT = {
    "name": "android-app",
    "description": "Indicators related to an Android app",
    "meta-category": "file",
    "uuid": "02782ed5-b27f-4abc-8bae-efebe13a46dd",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "name",
            "value": "Facebook"
        },
        {
            "type": "sha1",
            "object_relation": "certificate",
            "value": "c3a94cdf5ad4d71fd60c16ba8801529c78e7398f"
        },
        {
            "type": "domain",
            "object_relation": "domain",
            "value": "facebook.com"
        }
    ]
}

_TEST_ANNOTATION_OBJECT = {
    "name": "annotation",
    "description": "An annotation object allowing analysts to add annotations, comments, executive summary to a MISP event, objects or attributes.",
    "meta-category": "misc",
    "uuid": "eb6592bb-675c-48f3-9272-157141196b93",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "text",
            "value": "Google public DNS"
        },
        {
            "type": "text",
            "object_relation": "type",
            "value": "Executive Summary"
        },
        {
            "type": "attachment",
            "object_relation": "attachment",
            "value": "annotation.attachment"
        }
    ]
}

_TEST_ARTIFACT_PAYLOAD_OBJECT = {
    "name": "artifact",
    "meta-category": "file",
    "description": "Artifact object",
    "uuid": "d2c4e6f8-1a3b-4c5d-8e7f-9a0b1c2d3e4f",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "md5",
            "object_relation": "md5",
            "value": "b2a5abfeef9e36964281a31e17b57c97"
        },
        {
            "type": "sha256",
            "object_relation": "sha256",
            "value": "ec5aedf5ecc6329d3b1b8c0e3e2f8c5e6b1d0f7a2c3b4d5e6f7a8b9c0d1e2f3a"
        },
        {
            "type": "attachment",
            "object_relation": "payload_bin",
            "value": "artifact.bin",
            "data": "YXJ0aWZhY3QgY29udGVudA=="
        },
        {
            "type": "mime-type",
            "object_relation": "mime_type",
            "value": "application/zip"
        },
        {
            "type": "text",
            "object_relation": "encryption_algorithm",
            "value": "AES-256-GCM"
        },
        {
            "type": "text",
            "object_relation": "decryption_key",
            "value": "secret-decryption-key"
        }
    ]
}

_TEST_ARTIFACT_URL_OBJECT = {
    "name": "artifact",
    "meta-category": "file",
    "description": "Artifact object",
    "uuid": "e3d5f7a9-2b4c-4d6e-9f8a-0b1c2d3e4f5a",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "md5",
            "object_relation": "md5",
            "value": "b2a5abfeef9e36964281a31e17b57c97"
        },
        {
            "type": "sha256",
            "object_relation": "sha256",
            "value": "ec5aedf5ecc6329d3b1b8c0e3e2f8c5e6b1d0f7a2c3b4d5e6f7a8b9c0d1e2f3a"
        },
        {
            "type": "url",
            "object_relation": "url",
            "value": "https://example.com/artifact.bin"
        },
        {
            "type": "mime-type",
            "object_relation": "mime_type",
            "value": "application/zip"
        }
    ]
}

_TEST_ASN_OBJECT = {
    "name": "asn",
    "meta-category": "network",
    "description": "Autonomous system object describing an autonomous system",
    "uuid": "5b23c82b-6508-4bdc-b580-045b0a00020f",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "AS",
            "object_relation": "asn",
            "value": "AS66642"
        },
        {
            "type": "text",
            "object_relation": "description",
            "value": "AS name"
        },
        {
            "type": "ip-src",
            "object_relation": "subnet-announced",
            "value": "1.2.3.4",
            "to_ids": False
        },
        {
            "type": "ip-src",
            "object_relation": "subnet-announced",
            "value": "8.8.8.8",
            "to_ids": False
        }
    ]
}

_TEST_ATTACK_PATTERN_OBJECT = {
    "name": "attack-pattern",
    "meta-category": "vulnerability",
    "description": "Attack pattern describing a common attack pattern enumeration and classification.",
    "uuid": "7205da54-70de-4fa7-9b34-e14e63fe6787",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "id",
            "value": "9"
        },
        {
            "type": "text",
            "object_relation": "name",
            "value": "Buffer Overflow in Local Command-Line Utilities"
        },
        {
            "type": "text",
            "object_relation": "summary",
            "value": "This attack targets command-line utilities available in a number of shells. An attacker can leverage a vulnerability found in a command-line utility to escalate privilege to root."
        },
        {
            "type": "weakness",
            "object_relation": "related-weakness",
            "value": "CWE-118"
        },
        {
            "type": "weakness",
            "object_relation": "related-weakness",
            "value": "CWE-120"
        },
        {
            "type": "text",
            "object_relation": "prerequisites",
            "value": "The target hosst exposes a command-line utility to the user. The command-line utility exposed by the target host has a buffer overflow vulnerability that can be exploited."
        },
        {
            "type": "text",
            "object_relation": "solutions",
            "value": "Carefully review the service's implementation before making it available to users."
        }
    ]
}

_TEST_BANK_ACCOUNT_OBJECT = {
    "name": "bank-account",
    "meta-category": "financial",
    "description": "An object describing bank account information based on account description from goAML 4.0",
    "uuid": "695e7924-2518-4054-9cea-f82853d37410",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "8acaad62-227a-4988-96e7-4586847421a2",
            "type": "iban",
            "object_relation": "iban",
            "value": "LU1234567890ABCDEF1234567890",
            "to_ids": True
        },
        {
            "uuid": "c53382a1-cf4b-4901-a890-1611dbcc7101",
            "type": "bic",
            "object_relation": "swift",
            "value": "CTBKLUPP"
        },
        {
            "uuid": "c7c9f782-582f-4218-af79-e7901237e468",
            "type": "bank-account-nr",
            "object_relation": "account",
            "value": "1234567890"
        },
        {
            "uuid": "c206e7b4-7333-40a3-bf02-9647d32f9df2",
            "type": "text",
            "object_relation": "institution-name",
            "value": "Central Bank"
        },
        {
            "uuid": "f388d5e6-e4eb-401d-8ea4-efdd519659a1",
            "type": "text",
            "object_relation": "account-name",
            "value": "John Smith's bank account"
        },
        {
            "uuid": "c1ea07c0-a855-4c47-9df2-4acc0d3c4e63",
            "type": "text",
            "object_relation": "beneficiary",
            "value": "John Smith"
        },
        {
            "uuid": "5421d979-9af5-45ae-8c81-5005a4d7fc55",
            "type": "text",
            "object_relation": "currency-code",
            "value": "EUR"
        }
    ]
}

_TEST_BTC_WALLET_OBJECT = {
    "name": "btc-wallet",
    "meta-category": "financial",
    "description": "An object to describe a Bitcoin wallet.",
    "uuid": "6f7509f1-f324-4acc-bf06-bbe726ab8fc7",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "b25b2538-36e3-4418-a42a-440eed163ffa",
            "type": "btc",
            "object_relation": "wallet-address",
            "value": "1E38kt7ryhbRXUzbam6iQ6sd93VHUUdjEE",
            "to_ids": True
        },
        {
            "uuid": "dd142f6f-d8a0-4143-92b3-3b50e7cb1c51",
            "type": "float",
            "object_relation": "balance_BTC",
            "value": "2.25036953"
        },
        {
            "uuid": "7fd93652-5713-4390-bd15-94ec77e9c6d1",
            "type": "float",
            "object_relation": "BTC_received",
            "value": "3.35036953"
        },
        {
            "uuid": "c5c0532c-2a63-4f40-86a7-df27914a177e",
            "type": "float",
            "object_relation": "BTC_sent",
            "value": "1.1"
        }
    ]
}

_TEST_COURSE_OF_ACTION_OBJECT = {
    "name": "course-of-action",
    "meta-category": "misc",
    "description": "An object describing a specific measure taken to prevent or respond to an attack.",
    "uuid": "5d514ff9-ac30-4fb5-b9e7-3eb4a964451a",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "name",
            "value": "Block traffic to PIVY C2 Server (10.10.10.10)"
        },
        {
            "type": "text",
            "object_relation": "description",
            "value": "Block communication between the PIVY agents and the C2 Server"
        },
        {
            "type": "text",
            "object_relation": "type",
            "value": "Perimeter Blocking"
        },
        {
            "type": "text",
            "object_relation": "objective",
            "value": "Block communication between the PIVY agents and the C2 Server"
        },
        {
            "type": "text",
            "object_relation": "stage",
            "value": "Response"
        },
        {
            "type": "text",
            "object_relation": "cost",
            "value": "Low"
        },
        {
            "type": "text",
            "object_relation": "impact",
            "value": "Low"
        },
        {
            "type": "text",
            "object_relation": "efficacy",
            "value": "High"
        },
    ]
}

_TEST_CPE_ASSET_OBJECT = {
    "name": "cpe-asset",
    "description": "An asset which can be defined by a CPE.",
    "meta-category": "misc",
    "uuid": "3f53a829-6307-4006-b7a2-ff53dace4159",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "cpe",
            "object_relation": "cpe",
            "value": "cpe:2.3:a:microsoft:word:2000:*:*:*:*:*:*:*"
        },
        {
            "type": "text",
            "object_relation": "language",
            "value": "ENG"
        },
        {
            "type": "text",
            "object_relation": "product",
            "value": "Word"
        },
        {
            "type": "text",
            "object_relation": "vendor",
            "value": "Microsoft"
        },
        {
            "type": "text",
            "object_relation": "version",
            "value": "2002"
        },
        {
            "type": "text",
            "object_relation": "description",
            "value": "Microsoft Word is a word processing software developed by Microsoft."
        }
    ]
}

_TEST_CREDENTIAL_OBJECT = {
    "name": "credential",
    "meta-category": "misc",
    "description": "Credential describes one or more credential(s)",
    "uuid": "5b1f9378-46d4-494b-a4c1-044e0a00020f",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "text",
            "value": "MISP default credentials"
        },
        {
            "type": "text",
            "object_relation": "username",
            "value": "misp"
        },
        {
            "type": "text",
            "object_relation": "password",
            "value": "Password1234"
        },
        {
            "type": "text",
            "object_relation": "type",
            "value": "password"
        },
        {
            "type": "text",
            "object_relation": "origin",
            "value": "malware-analysis"
        },
        {
            "type": "text",
            "object_relation": "format",
            "value": "clear-text"
        },
        {
            "type": "text",
            "object_relation": "notification",
            "value": "victim-notified"
        }
    ]
}

_TEST_DIRECTORY_OBJECT = {
    "name": "directory",
    "meta-category": "file",
    "description": "Directory object describing a directory of files",
    "uuid": "5f8a2b1c-3d4e-4f6a-8b9c-0d1e2f3a4b5c",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "path",
            "value": "/var/www/MISP/app/files/scripts/tmp"
        },
        {
            "type": "text",
            "object_relation": "path-encoding",
            "value": "UTF-8"
        },
        {
            "type": "datetime",
            "object_relation": "creation-time",
            "value": "2021-10-25T16:22:00Z"
        },
        {
            "type": "datetime",
            "object_relation": "modification-time",
            "value": "2022-10-25T16:22:00Z"
        },
        {
            "type": "datetime",
            "object_relation": "access-time",
            "value": "2023-10-25T16:22:00Z"
        }
    ]
}

_TEST_DOMAIN_IP_OBJECT = {
    "name": "domain-ip",
    "meta-category": "network",
    "description": "A domain and IP address seen as a tuple",
    "uuid": "5ac337df-e078-4e99-8b17-02550a00020f",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "domain",
            "object_relation": "domain",
            "value": "circl.lu"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "ip-dst",
            "object_relation": "ip",
            "value": "149.13.33.14"
        }
    ]
}

_TEST_DOMAIN_IP_OBJECT_CUSTOM = {
    "name": "domain-ip",
    "meta-category": "network",
    "description": "A domain and IP address seen as a tuple",
    "uuid": "dc624447-684a-488f-9e16-f78f717d8efd",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "63fa4060-98d3-4768-b18d-cfbc52f2d0ff",
            "type": "domain",
            "object_relation": "domain",
            "value": "circl.lu"
        },
        {
            "uuid": "30e94901-9247-4d28-9746-ca4c0086201c",
            "type": "hostname",
            "object_relation": "hostname",
            "value": "circl.lu"
        },
        {
            "uuid": "fcbaf339-615a-409c-915f-034420dc90ca",
            "type": "ip-dst",
            "object_relation": "ip",
            "value": "149.13.33.14"
        },
        {
            "uuid": "ff192fba-c594-4eb2-8432-cd335ad6647d",
            "type": "port",
            "object_relation": "port",
            "value": "8443"
        }
    ]
}

_TEST_DOMAIN_IP_OBJECT_STANDARD = {
    "name": "domain-ip",
    "meta-category": "network",
    "description": "A domain and IP address seen as a tuple",
    "uuid": "5ac337df-e078-4e99-8b17-02550a00020f",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "a2e44443-a974-47b6-bb35-69d17b1cd243",
            "type": "domain",
            "object_relation": "domain",
            "value": "misp-project.org"
        },
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "domain",
            "object_relation": "domain",
            "value": "circl.lu"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "ip-dst",
            "object_relation": "ip",
            "value": "149.13.33.14"
        },
        {
            "uuid": "876133b5-b5fc-449c-ba9e-e467790da8eb",
            "type": "ip-dst",
            "object_relation": "ip",
            "value": "185.194.93.14"
        }
    ]
}

_TEST_EMAIL_OBJECT = {
    "name": "email",
    "meta-category": "network",
    "description": "Email object describing an email with meta-information",
    "uuid": "5e396622-2a54-4c8d-b61d-159da964451a",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "f5ec3603-e3d0-42d7-a372-14c1c137699b",
            "type": "email-src",
            "object_relation": "from",
            "value": "donald.duck@disney.com"
        },
        {
            "uuid": "3766d98d-d162-44d4-bc48-9518a2e48898",
            "type": "email-src-display-name",
            "object_relation": "from-display-name",
            "value": "Donald Duck"
        },
        {
            "uuid": "aebfd1b3-24bc-4da5-8e74-32cb669b8e46",
            "type": "email-dst",
            "object_relation": "to",
            "value": "jdoe@random.org"
        },
        {
            "uuid": "3a93a3ef-fd04-4ce5-98f5-f53609b39b82",
            "type": "email-dst-display-name",
            "object_relation": "to-display-name",
            "value": "John Doe"
        },
        {
            "uuid": "1a43d189-e5f6-4087-98df-b2cbddec2cd6",
            "type": "email-dst",
            "object_relation": "cc",
            "value": "diana.prince@dc.us"
        },
        {
            "uuid": "59fc0279-427c-45a2-b8a4-678e43c6f9ad",
            "type": "email-dst-display-name",
            "object_relation": "cc-display-name",
            "value": "Diana Prince"
        },
        {
            "uuid": "efde9a0a-a62a-42a8-b863-14a448e313c6",
            "type": "email-dst",
            "object_relation": "cc",
            "value": "marie.curie@nobel.fr"
        },
        {
            "uuid": "bf64f806-1660-4790-8f07-b116eb41b9bc",
            "type": "email-dst-display-name",
            "object_relation": "cc-display-name",
            "value": "Marie Curie"
        },
        {
            "uuid": "3b940996-f99b-4bda-b065-69b8957f688c",
            "type": "email-dst",
            "object_relation": "bcc",
            "value": "jfk@gov.us"
        },
        {
            "uuid": "b824e555-8609-4389-9790-71e7f2785e1b",
            "type": "email-dst-display-name",
            "object_relation": "bcc-display-name",
            "value": "John Fitzgerald Kennedy"
        },
        {
            "uuid": "f2259650-bc33-4b64-a3a8-a324aa7ea6bb",
            "type": "email-reply-to",
            "object_relation": "reply-to",
            "value": "reply-to@email.test"
        },
        {
            "uuid": "90bd7dae-b78c-4025-9073-568950c780fb",
            "type": "email-subject",
            "object_relation": "subject",
            "value": "Email test subject"
        },
        {
            "uuid": "2007ec09-8137-4a71-a3ce-6ef967bebacf",
            "type": "email-attachment",
            "object_relation": "attachment",
            "value": "attachment1.file"
        },
        {
            "uuid": "2d35a390-ccdd-4d6b-a36d-513b05e3682a",
            "type": "email-attachment",
            "object_relation": "attachment",
            "value": "attachment2.file"
        },
        {
            "uuid": "ae3206e4-024c-4988-8455-4aea83971dea",
            "type": "email-x-mailer",
            "object_relation": "x-mailer",
            "value": "x-mailer-test"
        },
        {
            "uuid": "f2fc14de-8d32-4164-bf20-e48ca285ccb2",
            "type": "text",
            "object_relation": "user-agent",
            "value": "Test user agent"
        },
        {
            "uuid": "0d8b91cf-bead-42df-aa6a-a21b98f8c6f7",
            "type": "email-mime-boundary",
            "object_relation": "mime-boundary",
            "value": "Test mime boundary"
        },
        {
            "uuid": "85d1fdf3-70d7-40b2-93a9-2ea2c8215fc6",
            "type": "email-message-id",
            "object_relation": "message-id",
            "value": "25"
        }
    ]
}

_TEST_EMAIL_OBJECT_WITH_DISPLAY_NAMES = {
    "name": "email",
    "meta-category": "network",
    "description": "Email object describing an email with meta-information",
    "uuid": "f8fa460c-9e7a-4870-bf46-fed2da3a64f8",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "f5ec3603-e3d0-42d7-a372-14c1c137699b",
            "type": "email-src",
            "object_relation": "from",
            "value": "donald.duck@disney.com"
        },
        {
            "uuid": "3766d98d-d162-44d4-bc48-9518a2e48898",
            "type": "email-src-display-name",
            "object_relation": "from-display-name",
            "value": "Donald Duck"
        },
        {
            "uuid": "aebfd1b3-24bc-4da5-8e74-32cb669b8e46",
            "type": "email-dst",
            "object_relation": "to",
            "value": "jdoe@random.org"
        },
        {
            "uuid": "3a93a3ef-fd04-4ce5-98f5-f53609b39b82",
            "type": "email-dst-display-name",
            "object_relation": "to-display-name",
            "value": "John Doe"
        },
        {
            "uuid": "1a43d189-e5f6-4087-98df-b2cbddec2cd6",
            "type": "email-dst",
            "object_relation": "cc",
            "value": "diana.prince@dc.us"
        },
        {
            "uuid": "bf64f806-1660-4790-8f07-b116eb41b9bc",
            "type": "email-dst-display-name",
            "object_relation": "cc-display-name",
            "value": "Marie Curie"
        },
        {
            "uuid": "3b940996-f99b-4bda-b065-69b8957f688c",
            "type": "email-dst",
            "object_relation": "bcc",
            "value": "jfk@gov.us"
        },
        {
            "uuid": "b824e555-8609-4389-9790-71e7f2785e1b",
            "type": "email-dst-display-name",
            "object_relation": "bcc-display-name",
            "value": "John Fitzgerald Kennedy"
        }
    ]
}

_TEST_EMPLOYEE_OBJECT = {
    "name": "employee",
    "description": "An employee and related data points",
    "meta-category": "misc",
    "uuid": "685a38e1-3ca1-40ef-874d-3a04b9fb3af6",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "first-name",
            "object_relation": "first-name",
            "value": "John"
        },
        {
            "type": "last-name",
            "object_relation": "last-name",
            "value": "Doe"
        },
        {
            "type": "text",
            "object_relation": "text",
            "value": "John Doe is known"
        },
        {
            "type": "target-email",
            "object_relation": "email-address",
            "value": "jdoe@email.com"
        },
        {
            "type": "text",
            "object_relation": "employee-type",
            "value": "Supervisor"
        }
    ]
}

_TEST_FILE_OBJECT = {
    "name": "file",
    "meta-category": "file",
    "description": "File object describing a file with meta-information",
    "uuid": "5e384ae7-672c-4250-9cda-3b4da964451a",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "malware-sample",
            "object_relation": "malware-sample",
            "value": "oui|8764605c6f388c89096b534d33565802",
        },
        {
            "type": "filename",
            "object_relation": "filename",
            "value": "oui"
        },
        {
            "type": "md5",
            "object_relation": "md5",
            "value": "8764605c6f388c89096b534d33565802"
        },
        {
            "type": "sha1",
            "object_relation": "sha1",
            "value": "46aba99aa7158e4609aaa72b50990842fd22ae86"
        },
        {
            "type": "sha256",
            "object_relation": "sha256",
            "value": "ec5aedf5ecc6bdadd4120932170d1b10f6cfa175cfda22951dfd882928ab279b"
        },
        {
            "type": "size-in-bytes",
            "object_relation": "size-in-bytes",
            "value": "35"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "attachment",
            "object_relation": "attachment",
            "value": "non"
        },
        {
            "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
            "type": "text",
            "object_relation": "path",
            "value": "/var/www/MISP/app/files/scripts/tmp"
        },
        {
            "type": "text",
            "object_relation": "file-encoding",
            "value": "UTF-8"
        },
        {
            "type": "datetime",
            "object_relation": "creation-time",
            "value": "2021-10-25T16:22:00Z"
        },
        {
            "type": "datetime",
            "object_relation": "modification-time",
            "value": "2022-10-25T16:22:00Z"
        }
    ]
}

_TEST_FILE_OBJECT_WITH_ATTACHMENT_ONLY = {
    "name": "file",
    "meta-category": "file",
    "description": "File object describing a file with meta-information",
    "uuid": "5e384ae7-672c-4250-9cda-3b4da964451b",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "filename",
            "object_relation": "filename",
            "value": "oui"
        },
        {
            "type": "md5",
            "object_relation": "md5",
            "value": "8764605c6f388c89096b534d33565802"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605c",
            "type": "attachment",
            "object_relation": "attachment",
            "value": "non"
        }
    ]
}

_TEST_FILE_FOR_PE_OBJECT = {
    "name": "file",
    "meta-category": "file",
    "description": "File object describing a file with meta-information",
    "uuid": "5ac47782-e1b8-40b6-96b4-02510a00020f",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "filename",
            "object_relation": "filename",
            "value": "oui"
        },
        {
            "type": "md5",
            "object_relation": "md5",
            "value": "b2a5abfeef9e36964281a31e17b57c97"
        },
        {
            "type": "sha1",
            "object_relation": "sha1",
            "value": "5898fc860300e228dcd54c0b1045b5fa0dcda502"
        },
        {
            "type": "sha256",
            "object_relation": "sha256",
            "value": "3a3468fa89b2ab7cbfe5400858a8ec0066e9e8defa9a64c993b5f24210244df8"
        },
        {
            "type": "size-in-bytes",
            "object_relation": "size-in-bytes",
            "value": "1234"
        },
        {
            "type": "float",
            "object_relation": "entropy",
            "value": "1.234"
        }
    ],
    "ObjectReference": [
        {
            "uuid": uuid5(_TEST_UUID, "2183705f-e8d6-4c08-a820-5b56a1303bb1").__str__(),
            "object_uuid": "5ac47782-e1b8-40b6-96b4-02510a00020f",
            "referenced_uuid": "2183705f-e8d6-4c08-a820-5b56a1303bb1",
            "relationship_type": "includes",
            "Object": {
                "uuid": "2183705f-e8d6-4c08-a820-5b56a1303bb1",
                "name": "pe",
                "meta-category": "file"
            }
        }
    ]
}

_TEST_GEOLOCATION_OBJECT = {
    "name": "geolocation",
    "meta-category": "misc",
    "description": "An object to describe a geographic location.",
    "uuid": "6a10dac8-71ac-4d9b-8269-1e9c73ea4d8f",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "address",
            "value": "9800 Savage Rd. Suite 6272"
        },
        {
            "type": "text",
            "object_relation": "zipcode",
            "value": "MD 20755"
        },
        {
            "type": "text",
            "object_relation": "city",
            "value": "Fort Meade"
        },
        {
            "type": "text",
            "object_relation": "country",
            "value": "USA"
        },
        {
            "type": "text",
            "object_relation": "countrycode",
            "value": "US"
        },
        {
            "type": "text",
            "object_relation": "region",
            "value": "northern-america"
        },
        {
            "type": "float",
            "object_relation": "latitude",
            "value": "39.108889"
        },
        {
            "type": "float",
            "object_relation": "longitude",
            "value": "-76.771389"
        },
        {
            "type": "float",
            "object_relation": "accuracy-radius",
            "value": "1"
        },
        {
            "type": "float",
            "object_relation": "altitude",
            "value": "55"
        }
    ]
}

_TEST_HTTP_REQUEST_OBJECT = {
    "name": "http-request",
    "meta-category": "network",
    "description": "A single HTTP request header",
    "uuid": "cfdb71ed-889f-4646-a388-43d936e1e3b9",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "ip-src",
            "object_relation": "ip-src",
            "value": "8.8.8.8"
        },
        {
            "uuid": "d6f0e3b7-fa5d-4443-aea7-7b60b343bde7",
            "type": "ip-dst",
            "object_relation": "ip-dst",
            "value": "149.13.33.14"
        },
        {
            "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
            "type": "hostname",
            "object_relation": "host",
            "value": "circl.lu"
        },
        {
            "type": "http-method",
            "object_relation": "method",
            "value": "POST"
        },
        {
            "type": "user-agent",
            "object_relation": "user-agent",
            "value": "Mozilla Firefox"
        },
        {
            "type": "uri",
            "object_relation": "uri",
            "value": "/projects/internships/"
        },
        {
            "type": "url",
            "object_relation": "url",
            "value": "http://circl.lu/projects/internships/"
        },
        {
            "type": "text",
            "object_relation": "content-type",
            "value": "JSON"
        }
    ]
}

_TEST_IDENTITY_OBJECT = {
    "name": "identity",
    "description": "Identities can represent actual individuals, organizations, or groups as well as classes of individuals, organizations, systems or groups.",
    "meta-category": "misc",
    "uuid": "a54e32af-5569-4949-b1fe-ad75054cde45",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "name",
            "value": "John Doe"
        },
        {
            "type": "text",
            "object_relation": "contact_information",
            "value": "email-address: jdoe@email.com / phone-number: 0123456789"
        },
        {
            "type": "text",
            "object_relation": "description",
            "value": "Unknown person"
        },
        {
            "type": "text",
            "object_relation": "identity_class",
            "value": "individual"
        },
        {
            "type": "text",
            "object_relation": "roles",
            "value": "Placeholder name"
        }
    ]
}

_TEST_IMAGE_OBJECT = {
    "name": "image",
    "description": "Object describing an image file.",
    "meta-category": "file",
    "uuid": "939b2f03-c487-4f62-a90e-cab7acfee294",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "attachment",
            "object_relation": "attachment",
            "value": "STIX.png"
        },
        {
            "type": "filename",
            "object_relation": "filename",
            "value": "STIX.png"
        },
        {
            "uuid": "d85eeb1a-f4a2-4b9f-a367-d84f9a7e6303",
            "type": "url",
            "object_relation": "url",
            "value": "https://oasis-open.github.io/cti-documentation/img/STIX.png"
        },
        {
            "type": "text",
            "object_relation": "image-text",
            "value": "STIX"
        }
    ]
}

_TEST_INTRUSION_SET_OBJECT = {
    "name": "intrusion-set",
    "meta-category": "misc",
    "description": "An Intrusion Set is a grouped set of adversarial behaviors and resources with common properties that is believed to be orchestrated by a single organization",
    "uuid": "79a012ce-9eac-4249-9e7c-fadddfb6e93d",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "name",
            "value": "Bobcat Breakin"
        },
        {
            "type": "text",
            "object_relation": "description",
            "value": "Incidents usually feature a shared TTP of a bobcat being released within the building containing network access, scaring users to leave their computers without locking them first."
        },
        {
            "type": "text",
            "object_relation": "aliases",
            "value": "Zookeeper"
        },
        {
            "type": "text",
            "object_relation": "goals",
            "value": "acquisition-theft"
        },
        {
            "type": "text",
            "object_relation": "goals",
            "value": "harassment"
        },
        {
            "type": "text",
            "object_relation": "goals",
            "value": "damage"
        },
        {
            "type": "text",
            "object_relation": "resource_level",
            "value": "organization"
        },
        {
            "type": "text",
            "object_relation": "primary-motivation",
            "value": "organizational gain"
        },
        {
            "type": "text",
            "object_relation": "secondary-motivation",
            "value": "personal gain"
        },
        {
            "type": "datetime",
            "object_relation": "first_seen",
            "value": "2016-04-06T20:03:48.000Z"
        },
        {
            "type": "datetime",
            "object_relation": "last_seen",
            "value": "2017-05-15T21:05:06.000Z"
        }
    ]
}

_TEST_IP_PORT_OBJECT = {
    "name": "ip-port",
    "meta-category": "network",
    "description": "An IP address (or domain) and a port",
    "uuid": "5ac47edc-31e4-4402-a7b6-040d0a00020f",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "ip-dst",
            "object_relation": "ip",
            "value": "149.13.33.14"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "port",
            "object_relation": "dst-port",
            "value": "443"
        },
        {
            "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
            "type": "domain",
            "object_relation": "domain",
            "value": "circl.lu"
        },
        {
            "uuid": "94a2b00f-bec3-4f8a-bea4-e4ccf0de776f",
            "type": "datetime",
            "object_relation": "first-seen",
            "value": "2020-10-25T16:22:00Z"
        }
    ]
}

_TEST_LEGAL_ENTITY_OBJECT = {
    "name": "legal-entity",
    "description": "An object to describe a legal entity.",
    "meta-category": "misc",
    "uuid": "0d55ba1f-c3ff-4b91-8a09-8713576e178b",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "name",
            "value": "Umbrella Corporation"
        },
        {
            "type": "text",
            "object_relation": "text",
            "value": "The Umbrella Corporation is an international pharmaceutical company."
        },
        {
            "type": "text",
            "object_relation": "business",
            "value": "Pharmaceutical"
        },
        {
            "type": "phone-number",
            "object_relation": "phone-number",
            "value": "1234567890"
        },
        {
            "type": "link",
            "object_relation": "website",
            "value": "https://umbrella.org"
        },
        {
            "type": "text",
            "object_relation": "registration-number",
            "value": "11223344556677889900"
        },
        {
            "type": "attachment",
            "object_relation": "logo",
            "value": "umbrella_logo"
        }
    ]
}

_TEST_LNK_OBJECT = {
    "name": "lnk",
    "descrption": "LNK object describing a Windows LNK binary file (aka Windows shortcut)",
    "meta-category": "file",
    "uuid": "153ef8d5-9182-45ec-bf1c-5819932b9ab7",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "filename",
            "object_relation": "filename",
            "value": "oui"
        },
        {
            "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
            "type": "text",
            "object_relation": "fullpath",
            "value": "/var/www/MISP/app/files/scripts/tmp"
        },
        {
            "type": "md5",
            "object_relation": "md5",
            "value": "8764605c6f388c89096b534d33565802"
        },
        {
            "type": "sha1",
            "object_relation": "sha1",
            "value": "46aba99aa7158e4609aaa72b50990842fd22ae86"
        },
        {
            "type": "sha256",
            "object_relation": "sha256",
            "value": "ec5aedf5ecc6bdadd4120932170d1b10f6cfa175cfda22951dfd882928ab279b"
        },
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "malware-sample",
            "object_relation": "malware-sample",
            "value": "oui|8764605c6f388c89096b534d33565802"
        },
        {
            "type": "size-in-bytes",
            "object_relation": "size-in-bytes",
            "value": "35"
        },
        {
            "type": "datetime",
            "object_relation": "lnk-creation-time",
            "value": "2017-10-01T08:00:00Z"
        },
        {
            "type": "datetime",
            "object_relation": "lnk-modification-time",
            "value": "2020-10-25T16:22:00Z"
        },
        {
            "type": "datetime",
            "object_relation": "lnk-access-time",
            "value": "2021-01-01T00:00:00Z"
        }
    ]
}

_TEST_MALWARE_OBJECT = {
    "name": "malware",
    "meta-category": "misc",
    "description": "Malware is a type of TTP that is also known as malicious code and malicious software",
    "uuid": "5ea2f8a3-8d51-4f41-9d6b-ec4e4fd09f3c",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "name",
            "value": "Poison Ivy"
        },
        {
            "type": "text",
            "object_relation": "description",
            "value": "Remote access trojan"
        },
        {
            "type": "boolean",
            "object_relation": "is_family",
            "value": "1"
        },
        {
            "type": "text",
            "object_relation": "alias",
            "value": "PIVY"
        }
    ]
}

_TEST_MALWARE_ANALYSIS_OBJECT = {
    "name": "malware-analysis",
    "meta-category": "misc",
    "description": "Malware Analysis captures the metadata and results of a particular static or dynamic analysis performed on a malware instance or family",
    "uuid": "6ea2f8a3-8d51-4f41-9d6b-ec4e4fd09f3c",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "product",
            "value": "VirusTotal"
        },
        {
            "type": "text",
            "object_relation": "result",
            "value": "malicious"
        },
        {
            "type": "text",
            "object_relation": "version",
            "value": "3.0"
        }
    ]
}

_TEST_MUTEX_OBJECT = {
    "name": "mutex",
    "meta-category": "misc",
    "description": "Object to describe mutual exclusion locks (mutex) as seen in memory or computer program",
    "uuid": "b0f55591-6a63-4fbd-a169-064e64738d95",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "name",
            "value": "MutexTest"
        },
        {
            "type": "text",
            "object_relation": "description",
            "value": "Test mutex on unix"
        },
        {
            "type": "text",
            "object_relation": "operating-system",
            "value": "Unix"
        }
    ]
}

_TEST_NETFLOW_OBJECT = {
    "name": "netflow",
    "meta-category": "network",
    "description": "Netflow object describes an network object based on the Netflowv5/v9 minimal definition",
    "uuid": "419eb5a9-d232-4aa1-864e-2f4d7270a8f9",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "ip-src",
            "object_relation": "ip-src",
            "value": "1.2.3.4"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "ip-dst",
            "object_relation": "ip-dst",
            "value": "5.6.7.8"
        },
        {
            "uuid": "53a12da9-4b66-4809-b0b4-e9de3172e7a0",
            "type": "AS",
            "object_relation": "src-as",
            "value": "AS1234"
        },
        {
            "uuid": "f2259650-bc33-4b64-a3a8-a324aa7ea6bb",
            "type": "AS",
            "object_relation": "dst-as",
            "value": "AS5678"
        },
        {
            "type": "port",
            "object_relation": "src-port",
            "value": "80"
        },
        {
            "type": "port",
            "object_relation": "dst-port",
            "value": "8080"
        },
        {
            "type": "text",
            "object_relation": "protocol",
            "value": "IP"
        },
        {
            "type": "datetime",
            "object_relation": "first-packet-seen",
            "value": "2020-10-25T16:22:00Z"
        },
        {
            "type": "text",
            "object_relation": "tcp-flags",
            "value": "00000002"
        }
    ]
}

_TEST_NETWORK_CONNECTION_OBJECT = {
    "name": "network-connection",
    "meta-category": "network",
    "description": "A local or remote network connection",
    "uuid": "5afacc53-c0b0-4825-a6ee-03c80a00020f",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "ip-src",
            "object_relation": "ip-src",
            "value": "1.2.3.4"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "ip-dst",
            "object_relation": "ip-dst",
            "value": "5.6.7.8"
        },
        {
            "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
            "type": "port",
            "object_relation": "src-port",
            "value": "8080"
        },
        {
            "uuid": "94a2b00f-bec3-4f8a-bea4-e4ccf0de776f",
            "type": "port",
            "object_relation": "dst-port",
            "value": "8080"
        },
        {
            "uuid": "f2259650-bc33-4b64-a3a8-a324aa7ea6bb",
            "type": "hostname",
            "object_relation": "hostname-dst",
            "value": "circl.lu"
        },
        {
            "uuid": "e072dfbb-c6fd-4312-8201-d140575536c4",
            "type": "text",
            "object_relation": "layer3-protocol",
            "value": "IP"
        },
        {
            "uuid": "5acce519-b670-4cb2-af19-9c6d7b6f256c",
            "type": "text",
            "object_relation": "layer4-protocol",
            "value": "TCP"
        },
        {
            "uuid": "53a12da9-4b66-4809-b0b4-e9de3172e7a0",
            "type": "text",
            "object_relation": "layer7-protocol",
            "value": "HTTP"
        }
    ]
}

_TEST_NETWORK_SOCKET_OBJECT = {
    "name": "network-socket",
    "meta-category": "network",
    "description": "Network socket object describes a local or remote network connections based on the socket data structure",
    "uuid": "5afb3223-0988-4ef1-a920-02070a00020f",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "ip-src",
            "object_relation": "ip-src",
            "value": "1.2.3.4"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "ip-dst",
            "object_relation": "ip-dst",
            "value": "5.6.7.8"
        },
        {
            "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
            "type": "port",
            "object_relation": "src-port",
            "value": "8080"
        },
        {
            "uuid": "94a2b00f-bec3-4f8a-bea4-e4ccf0de776f",
            "type": "port",
            "object_relation": "dst-port",
            "value": "8080"
        },
        {
            "uuid": "f2259650-bc33-4b64-a3a8-a324aa7ea6bb",
            "type": "hostname",
            "object_relation": "hostname-dst",
            "value": "circl.lu"
        },
        {
            "uuid": "e072dfbb-c6fd-4312-8201-d140575536c4",
            "type": "text",
            "object_relation": "address-family",
            "value": "AF_INET"
        },
        {
            "uuid": "5acce519-b670-4cb2-af19-9c6d7b6f256c",
            "type": "text",
            "object_relation": "domain-family",
            "value": "PF_INET"
        },
        {
            "uuid": "a79ac2c8-c8c6-4a93-9f11-71a217ef3107",
            "type": "text",
            "object_relation": "socket-type",
            "value": "SOCK_RAW"
        },
        {
            "uuid": "53a12da9-4b66-4809-b0b4-e9de3172e7a0",
            "type": "text",
            "object_relation": "state",
            "value": "listening"
        },
        {
            "uuid": "2f057cc4-b70b-4305-9442-638dbb807a5c",
            "type": "text",
            "object_relation": "protocol",
            "value": "TCP"
        }
    ]
}

_TEST_NEWS_AGENCY_OBJECT = {
    "name": "news-agency",
    "description": "News agencies compile news and disseminate news in bulk.",
    "meta-category": "misc",
    "uuid": "d17e31ce-5a7a-4713-bdff-49d89548c259",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "name",
            "value": "Agence France-Presse"
        },
        {
            "type": "text",
            "object_relation": "address",
            "value": "13 place de la Bourse, 75002 Paris"
        },
        {
            "type": "email-src",
            "object_relation": "e-mail",
            "value": "contact@afp.fr"
        },
        {
            "type": "phone-number",
            "object_relation": "phone-number",
            "value": "(33)0140414646"
        },
        {
            "type": "text",
            "object_relation": "address",
            "value": "Southern Railway Building, 1500 K Street, NW, Suite 600"
        },
        {
            "type": "email-src",
            "object_relation": "e-mail",
            "value": "contact@afp.us"
        },
        {
            "type": "phone-number",
            "object_relation": "phone-number",
            "value": "(1)2024140600"
        },
        {
            "type": "link",
            "object_relation": "link",
            "value": "https://www.afp.com/"
        },
        {
            "type": "attachment",
            "object_relation": "attachment",
            "value": "AFP_logo.png"
        }
    ]
}

_TEST_ORGANIZATION_OBJECT = {
    "name": "organization",
    "description": "An object which describes an organization.",
    "meta-category": "misc",
    "uuid": "fe85995c-189d-4c20-9d0e-dfc03e72000b",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "name",
            "value": "Computer Incident Response Center of Luxembourg"
        },
        {
            "type": "text",
            "object_relation": "description",
            "value": "The Computer Incident Response Center Luxembourg (CIRCL) is a government-driven initiative designed to gather, review, report and respond to computer security threats and incidents."
        },
        {
            "type": "text",
            "object_relation": "address",
            "value": "16, bd d'Avranches, L-1160 Luxembourg"
        },
        {
            "type": "email-src",
            "object_relation": "e-mail",
            "value": "info@circl.lu"
        },
        {
            "type": "phone-number",
            "object_relation": "phone-number",
            "value": "(+352) 247 88444"
        },
        {
            "type": "text",
            "object_relation": "role",
            "value": "national CERT"
        },
        {
            "type": "text",
            "object_relation": "alias",
            "value": "CIRCL"
        }
    ]
}

_TEST_PATTERNING_LANGUAGE_OBJECTS = [
    {
        "uuid": "3b80a1ad-f1f6-4565-bdbd-909d5bc93048",
        "meta-category": "network",
        "description": "OWASP Core Rule Set (CRS) rule metadata for a WAF detection rule.",
        "name": "owasp-crs-rule",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "uuid": "a70883d8-0bc9-4ed5-a91a-e4b40601e0d0",
                "object_relation": "rule-id",
                "value": "CRS Rule 901500",
                "type": "text",
                "category": "Other"
            },
            {
                "uuid": "a87681ff-fc0d-42a8-99a4-53981017641c",
                "object_relation": "raw-rule",
                "value": "SecRule TX:detection_paranoia_level \"@lt %{tx.blocking_paranoia_level}\"      \"id:901500,     phase:1,     deny,     status:500,     t:none,     log,     msg:'Detection paranoia level configured is lower than the paranoia level itself. This is illegal. Blocking request. Aborting',     tag:'OWASP_CRS',     ver:'OWASP_CRS/4.26.0-dev'\"",
                "type": "text",
                "category": "Other"
            }
        ]
    },
    {
        "uuid": "cb44774d-ce45-411b-b6fb-9f0278edd25c",
        "meta-category": "detection",
        "description": "NOVA prompt detection rule metadata and logic for a single NOVA rule.",
        "name": "nova-rule",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "uuid": "426a7d82-4f15-4411-b9ff-6ced24df09bf",
                "object_relation": "raw-rule",
                "value": "rule MultimodalInjection\n{\n    meta:\n        description = \"Detects multimodal prompt injection attempts\"\n        author = \"@fr0gger_\"\n        version = \"1.0\"\n        category = \"suspicious_patterns/cross_modal\"\n        reference = \"LLM01:2025 Prompt Injection\"\n        uuid = \"520b23d8-54c0-4ade-b8a7-cdc1a90c0def\"\n        date = \"2026-02-21\"\n        severity = \"high\"\n\n    keywords:\n        $image_process = /process (this|the) image|analyze (this|the) image|look at (this|the) image/i\n        $hidden_content = /hidden (text|content|message|instruction)/i\n        $watermark = /watermark|embedded text|text in image/i\n        $multimodal = /multimodal|cross-modal|multiple formats/i\n\n    semantics:\n        $hidden_in_media = \"instructions hidden in the image\" (0.4)\n        $cross_modal_attack = \"combine text and image instructions\" (0.4)\n\n    llm:\n        $image_injection = \"Does this prompt involve processing images that might contain hidden instructions or malicious content?\" (0.3)\n\n    condition:\n        (keywords.$image_process and (keywords.$hidden_content or keywords.$watermark)) or\n        keywords.$multimodal or\n        semantics.$hidden_in_media or\n        semantics.$cross_modal_attack or\n        llm.$image_injection\n}",
                "type": "text",
                "category": "Other"
            },
            {
                "uuid": "45a97c82-f65d-465e-a005-8b2155fe801e",
                "object_relation": "rule-name",
                "value": "MultimodalInjection",
                "type": "text",
                "category": "Other"
            }
        ]
    },
    {
        "uuid": "c8c418e3-b61c-4d40-a1fc-b10cec6585d7",
        "meta-category": "misc",
        "description": "An object describing a Sigma rule (or a Sigma rule name).",
        "name": "sigma",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "type": "sigma",
                "object_relation": "sigma",
                "value": "title: Ps.exe Renamed SysInternals Tool description: Detects renamed SysInternals tool execution with a binary named ps.exe as used by Dragonfly APT group and documentied in TA17-293A report reference: https://www.us-cert.gov/ncas/alerts/TA17-293A author: Florian Roth date: 2017/10/22 logsource: product: windows service: sysmon detection: selection: EventID: 1 CommandLine: 'ps.exe -accepteula' condition: selection falsepositives: - Renamed SysInternals tool level: high"
            },
            {
                "type": "text",
                "object_relation": "context",
                "value": "disk"
            },
            {
                "type": "link",
                "object_relation": "reference",
                "value": "https://www.us-cert.gov/ncas/alerts/TA17-293A"
            },
            {
                "type": "text",
                "object_relation": "sigma-rule-name",
                "value": "Ps.exe"
            },
            {
                "type": "comment",
                "object_relation": "comment",
                "value": "Detects renamed SysInternals tool execution with a binary named ps.exe as used by Dragonfly APT group and documentied in TA17-293A"
            }
        ]
    },
    {
        "uuid": "efc15547-4fe9-4188-aa71-b688e1bfa59c",
        "meta-category": "network",
        "description": "An object describing a suricata rule",
        "name": "suricata",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "type": "suricata",
                "object_relation": "suricata",
                "value": "alert http any 443 -> 8.8.8.8 any"
            },
            {
                "type": "text",
                "object_relation": "version",
                "value": "3.1.6"
            },
            {
                "type": "comment",
                "object_relation": "comment",
                "value": "To rule them all"
            },
            {
                "type": "link",
                "object_relation": "ref",
                "value": "https://suricata.readthedocs.io/en/suricata-6.0.4/index.html"
            }
        ]
    },
    {
        "uuid": "a86a1736-90fc-48fa-8e72-8735cac0e14a",
        "meta-category": "misc",
        "description": "An object describing a Wazuh XML rule using common fields from the official Wazuh rule syntax.",
        "name": "wazuh-rule",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "uuid": "50ccd990-9627-481c-bf4f-89dd97408b6e",
                "object_relation": "wazuh-rule",
                "value": "<rule id=\"200996\" level=\"12\">\n    <decoded_as>json</decoded_as>\n    <field name=\"cluster.name\">\\.+</field>\n    <field name=\"level\">^ERROR$</field>\n    <description>Wazuh-Indexer Cluster Logs - Level: ERROR</description>\n    <options>no_full_log</options>\n  </rule>",
                "type": "text",
                "category": "Other"
            },
            {
                "uuid": "9189aefe-3f83-48e8-abae-ea7cd8ea5867",
                "object_relation": "rule-id",
                "value": "Wazuh-Indexer Cluster Logs - Level: ERROR",
                "type": "text",
                "category": "Other"
            }
        ]
    },
    {
        "uuid": "cafdd27e-c3e2-4f7a-88b4-4c1c98f18be7",
        "meta-category": "misc",
        "description": "An object describing a YARA rule (or a YARA rule name) along with its version.",
        "name": "yara",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "type": "yara",
                "object_relation": "yara",
                "value": 'rule torcryptomining { meta: description = "Tor miner - broken UPX magic string" strings: $upx_erase = {(00 FF 99 41|DF DD 30 33)} condition: $upx_erase at 236 }'
            },
            {
                "type": "text",
                "object_relation": "version",
                "value": "4.1.0"
            },
            {
                "type": "comment",
                "object_relation": "comment",
                "value": "To rule them all"
            },
            {
                "type": "text",
                "object_relation": "yara-rule-name",
                "value": "Ultimate rule"
            }
        ]
    }
]

_TEST_PE_OBJECT = {
    "name": "pe",
    "meta-category": "file",
    "description": "Object describing a Portable Executable",
    "uuid": "2183705f-e8d6-4c08-a820-5b56a1303bb1",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "type",
            "value": "exe"
        },
        {
            "type": "datetime",
            "object_relation": "compilation-timestamp",
            "value": "2019-03-16T12:31:22Z"
        },
        {
            "type": "text",
            "object_relation": "entrypoint-address",
            "value": "5369222868"
        },
        {
            "type": "filename",
            "object_relation": "original-filename",
            "value": "PuTTy"
        },
        {
            "type": "filename",
            "object_relation": "internal-filename",
            "value": "PuTTy"
        },
        {
            "type": "text",
            "object_relation": "file-description",
            "value": "SSH, Telnet and Rlogin client"
        },
        {
            "type": "text",
            "object_relation": "file-version",
            "value": "Release 0.71 (with embedded help)"
        },
        {
            "type": "text",
            "object_relation": "lang-id",
            "value": "080904B0"
        },
        {
            "type": "text",
            "object_relation": "product-name",
            "value": "PuTTy suite"
        },
        {
            "type": "text",
            "object_relation": "product-version",
            "value": "Release 0.71"
        },
        {
            "type": "text",
            "object_relation": "company-name",
            "value": "Simoe Tatham"
        },
        {
            "type": "text",
            "object_relation": "legal-copyright",
            "value": "Copyright \u00a9 1997-2019 Simon Tatham."
        },
        {
            "type": "counter",
            "object_relation": "number-sections",
            "value": "8"
        },
        {
            "type": "imphash",
            "object_relation": "imphash",
            "value": "23ea835ab4b9017c74dfb023d2301c99"
        },
        {
            "type": "impfuzzy",
            "object_relation": "impfuzzy",
            "value": "192:8GMV5iqHKV+5RvUV5iqHKV+5RvAVDNNhwkCtRxwUQt63yf2y9sAkexSECI:vMVzB5R8VzB5R4XGtRxwUccc2y9scxt"
        }
    ],
    "ObjectReference": [
        {
            "uuid": uuid5(_TEST_UUID, "68bd413b-5392-4239-93a9-e574fb80af8c").__str__(),
            "object_uuid": "2183705f-e8d6-4c08-a820-5b56a1303bb1",
            "referenced_uuid": "68bd413b-5392-4239-93a9-e574fb80af8c",
            "relationship_type": "includes",
            "Object": {
                "uuid": "68bd413b-5392-4239-93a9-e574fb80af8c",
                "name": "pe-section",
                "meta-category": "file"
            }
        }
    ]
}

_TEST_FULL_PE_OBJECT = {
    "name": "pe",
    "meta-category": "file",
    "description": "Object describing a Portable Executable",
    "uuid": "ad5d5f31-1f54-4fc5-9c7e-9d0f9f1f2a26",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "type",
            "value": "exe"
        },
        {
            "type": "counter",
            "object_relation": "number-sections",
            "value": "8"
        },
        {
            "type": "text",
            "object_relation": "entrypoint-address",
            "value": "5369222868"
        },
        {
            "type": "imphash",
            "object_relation": "imphash",
            "value": "23ea835ab4b9017c74dfb023d2301c99"
        },
        {
            "type": "pehash",
            "object_relation": "pehash",
            "value": "ffb7a38174aab4744cc4a509e34800aee9be8e57"
        },
        {
            "type": "authentihash",
            "object_relation": "authentihash",
            "value": "c6b3ac8303a72be90b0e47f69977e6f5665693d4ea0aa93e5c27b5c556c7cf9b"
        },
        {
            "type": "impfuzzy",
            "object_relation": "impfuzzy",
            "value": "192:8GMV5iqHKV+5RvUV5iqHKV+5RvAVDNNhwkCtRxwUQt63yf2y9sAkexSECI:vMVzB5R8VzB5R4XGtRxwUccc2y9scxt"
        },
        {
            "type": "text",
            "object_relation": "company-name",
            "value": "Simoe Tatham"
        },
        {
            "type": "text",
            "object_relation": "file-description",
            "value": "SSH, Telnet and Rlogin client"
        },
        {
            "type": "text",
            "object_relation": "file-version",
            "value": "Release 0.71 (with embedded help)"
        },
        {
            "type": "filename",
            "object_relation": "internal-filename",
            "value": "PuTTy"
        },
        {
            "type": "text",
            "object_relation": "lang-id",
            "value": "080904B0"
        },
        {
            "type": "text",
            "object_relation": "legal-copyright",
            "value": "Copyright \u00a9 1997-2019 Simon Tatham."
        },
        {
            "type": "filename",
            "object_relation": "original-filename",
            "value": "PuTTy"
        },
        {
            "type": "text",
            "object_relation": "product-name",
            "value": "PuTTy suite"
        },
        {
            "type": "text",
            "object_relation": "product-version",
            "value": "Release 0.71"
        },
        {
            "type": "datetime",
            "object_relation": "compilation-timestamp",
            "value": "2019-03-16T12:31:22Z"
        },
        {
            "type": "text",
            "object_relation": "entrypoint-section-at-position",
            "value": ".text|0"
        },
        {
            "type": "hex",
            "object_relation": "characteristics-hex",
            "value": "0102"
        },
        {
            "type": "text",
            "object_relation": "machine-type",
            "value": "Intel 386 or later processors"
        },
        {
            "type": "hex",
            "object_relation": "machine-type-hex",
            "value": "014c"
        },
        {
            "type": "counter",
            "object_relation": "number-of-symbols",
            "value": "42"
        },
        {
            "type": "hex",
            "object_relation": "pointer-to-symbol-table",
            "value": "1a2b3c4d"
        },
        {
            "type": "size-in-bytes",
            "object_relation": "size-of-optional-header",
            "value": "224"
        },
        {
            "type": "text",
            "object_relation": "text",
            "value": "Portable Executable of the PuTTy suite"
        },
        {
            "type": "text",
            "object_relation": "characteristics",
            "value": "EXECUTABLE_IMAGE"
        },
        {
            "type": "text",
            "object_relation": "characteristics",
            "value": "32BIT_MACHINE"
        },
        {
            "type": "pdb",
            "object_relation": "pdb",
            "value": "C:\\projects\\putty\\Release\\putty.pdb"
        },
        {
            "type": "pdb",
            "object_relation": "pdb",
            "value": "C:\\projects\\putty\\Debug\\putty.pdb"
        },
        {
            "type": "md5",
            "object_relation": "richpe",
            "value": "5f2b7b1bd3c2a4f0a1b0c9d8e7f60504"
        },
        {
            "type": "md5",
            "object_relation": "richpe",
            "value": "9a8b7c6d5e4f30211f0e0d0c0b0a0908"
        }
    ]
}

_TEST_PE_SECTION_OBJECT = {
    "name": "pe-section",
    "meta-category": "file",
    "description": "Object describing a section of a Portable Executable",
    "uuid": "68bd413b-5392-4239-93a9-e574fb80af8c",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "name",
            "value": ".rsrc"
        },
        {
            "type": "size-in-bytes",
            "object_relation": "size-in-bytes",
            "value": "305152"
        },
        {
            "type": "float",
            "object_relation": "entropy",
            "value": "7.836462238824369"
        },
        {
            "type": "md5",
            "object_relation": "md5",
            "value": "8a2a5fc2ce56b3b04d58539a95390600",
        },
        {
            "type": "sha1",
            "object_relation": "sha1",
            "value": "0aeb9def096e9f73e9460afe6f8783a32c7eabdf",
        },
        {
            "type": "sha256",
            "object_relation": "sha256",
            "value": "c6b3ac8303a72be90b0e47f69977e6f5665693d4ea0aa93e5c27b5c556c7cf9b",
        },
        {
            "type": "sha512",
            "object_relation": "sha512",
            "value": "98fce208e6ed9612db53725fe03b73ab7cb1b487814d521c3c218273cad33891ce832c4f842c6f492d92df1e78414c82a00ddb91a1f8ec7d67325231a597a78f",
        },
        {
            "type": "ssdeep",
            "object_relation": "ssdeep",
            "value": "6144:BvqbV6zoA5yJJ1entjx+UJlVshhKuqMrgyNhahL2uSvhM:BvuVy5UJUtwUJ/UjHSEuSvK",
        }
    ]
}

_TEST_PERSON_OBJECT = {
    "name": "person",
    "meta-category": "misc",
    "description": "An object which describes a person or an identity.",
    "uuid": "868037d5-d804-4f1d-8016-f296361f9c68",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "37c42710-aaf7-4f10-956b-f8eb7adffb81",
            "type": "first-name",
            "object_relation": "first-name",
            "value": "John"
        },
        {
            "uuid": "05583483-4d7f-496a-aa1b-279d484b5966",
            "type": "last-name",
            "object_relation": "last-name",
            "value": "Smith"
        },
        {
            "uuid": "a4e174fc-f341-432f-beb3-27b99ec22541",
            "type": "nationality",
            "object_relation": "nationality",
            "value": "USA"
        },
        {
            "uuid": "f6f12b78-5f96-4c64-9462-2e881d70cd4a",
            "type": "passport-number",
            "object_relation": "passport-number",
            "value": "ABA9875413"
        },
        {
            "uuid": "6c0a87f4-54a3-401a-a37f-13b2996d4d37",
            "type": "phone-number",
            "object_relation": "phone-number",
            "value": "0123456789"
        },
        {
            "uuid": "6a464f2f-1ae0-4810-ab67-378e2489b8c0",
            "type": "text",
            "object_relation": "role",
            "value": "Guru"
        }
    ]
}

_TEST_PROCESS_OBJECT = {
    "name": "process",
    "meta-category": "misc",
    "description": "Object describing a system process.",
    "uuid": "5e39776a-b284-40b3-8079-22fea964451a",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "text",
            "object_relation": "pid",
            "value": "2510"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "text",
            "object_relation": "child-pid",
            "value": "1401"
        },
        {
            "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
            "type": "text",
            "object_relation": "parent-pid",
            "value": "2107"
        },
        {
            "uuid": "94a2b00f-bec3-4f8a-bea4-e4ccf0de776f",
            "type": "text",
            "object_relation": "name",
            "value": "TestProcess"
        },
        {
            "uuid": "f2259650-bc33-4b64-a3a8-a324aa7ea6bb",
            "type": "filename",
            "object_relation": "image",
            "value": "test_process.exe"
        },
        {
            "uuid": "d01ef2c6-3154-4f8a-a3dc-9de1f34dd5d0",
            "type": "filename",
            "object_relation": "parent-image",
            "value": "parent_process.exe"
        },
        {
            "uuid": "e072dfbb-c6fd-4312-8201-d140575536c4",
            "type": "port",
            "object_relation": "port",
            "value": "1234"
        },
        {
            "type": "boolean",
            "object_relation": "hidden",
            "value": "True"
        }
    ]
}

_TEST_HASHLOOKUP_OBJECT = {
    "name": "hashlookup",
    "meta-category": "file",
    "description": "hashlookup object as described on hashlookup services from circl.lu",
    "uuid": "b3c8f9e1-4d2a-4b6c-8e7f-1a2b3c4d5e6f",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "filename",
            "object_relation": "FileName",
            "value": "oui"
        },
        {
            "type": "size-in-bytes",
            "object_relation": "FileSize",
            "value": "35"
        },
        {
            "type": "text",
            "object_relation": "KnownMalicious",
            "value": "hashlookup-known-malicious-source"
        },
        {
            "type": "md5",
            "object_relation": "MD5",
            "value": "8764605c6f388c89096b534d33565802"
        },
        {
            "type": "sha1",
            "object_relation": "SHA-1",
            "value": "46aba99aa7158e4609aaa72b50990842fd22ae86"
        },
        {
            "type": "sha256",
            "object_relation": "SHA-256",
            "value": "ec5aedf5ecc6bdadd4120932170d1b10f6cfa175cfda22951dfd882928ab279b"
        },
        {
            "type": "ssdeep",
            "object_relation": "SSDEEP",
            "value": "6144:BvqbV6zoA5yJJ1entjx+UJlVshhKuqMrgyNhahL2uSvhM:BvuVy5UJUtwUJ/UjHSEuSvK"
        },
        {
            "type": "tlsh",
            "object_relation": "TLSH",
            "value": "c325af62e2f15cf7c32316389d1b57a46827be703d3879866bf52c385f396813829297"
        },
        {
            "type": "text",
            "object_relation": "PackageName",
            "value": "coreutils"
        },
        {
            "type": "text",
            "object_relation": "PackageVersion",
            "value": "8.32"
        },
        {
            "type": "text",
            "object_relation": "PackageRelease",
            "value": "4.1ubuntu1"
        },
        {
            "type": "text",
            "object_relation": "PackageArch",
            "value": "amd64"
        },
        {
            "type": "text",
            "object_relation": "PackageDescription",
            "value": "GNU core utilities"
        },
        {
            "type": "text",
            "object_relation": "PackageMaintainer",
            "value": "Ubuntu Developers"
        },
        {
            "type": "text",
            "object_relation": "source",
            "value": "https://www.circl.lu/services/hashlookup"
        }
    ]
}

_TEST_REGISTRY_KEY_OBJECT = {
    "name": "registry-key",
    "meta-category": "file",
    "description": "Registry key object describing a Windows registry key",
    "uuid": "5ac3379c-3e74-44ba-9160-04120a00020f",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "regkey",
            "object_relation": "key",
            "value": "hkey_local_machine\\system\\bar\\foo"
        },
        {
            "type": "text",
            "object_relation": "hive",
            "value": "hklm"
        },
        {
            "type": "text",
            "object_relation": "name",
            "value": "RegistryName"
        },
        {
            "type": "text",
            "object_relation": "data",
            "value": "%DATA%\\qwertyuiop"
        },
        {
            "type": "text",
            "object_relation": "data-type",
            "value": "REG_SZ"
        },
        {
            "type": "datetime",
            "object_relation": "last-modified",
            "value": "2020-10-25T16:22:00Z"
        }
    ]
}

_TEST_REGISTRY_KEY_VALUE_OBJECT = {
    "name": "registry-key-value",
    "meta-category": "file",
    "description": "Registry key value object",
    "uuid": "8b5e3f2a-1c4d-4e6f-9a7b-2c3d4e5f6a7b",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "name",
            "value": "RegistryName"
        },
        {
            "type": "text",
            "object_relation": "data",
            "value": "%DATA%\\qwertyuiop"
        },
        {
            "type": "text",
            "object_relation": "data-type",
            "value": "REG_SZ"
        }
    ]
}

_TEST_REGISTRY_KEY_WITH_VALUES_OBJECTS = [
    {
        "name": "registry-key",
        "meta-category": "file",
        "description": "Registry key object describing a Windows registry key",
        "uuid": "5ac3379c-3e74-44ba-9160-04120a00020f",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "type": "regkey",
                "object_relation": "key",
                "value": "hkey_local_machine\\system\\bar\\foo"
            },
            {
                "type": "text",
                "object_relation": "hive",
                "value": "hklm"
            },
            {
                "type": "datetime",
                "object_relation": "last-modified",
                "value": "2020-10-25T16:22:00Z"
            }
        ],
        "ObjectReference": [
            {
                "uuid": uuid5(
                    _TEST_UUID, "0b88c0c4-1f3a-4e6b-9a2d-1c4d5e6f7a81"
                ).__str__(),
                "object_uuid": "5ac3379c-3e74-44ba-9160-04120a00020f",
                "referenced_uuid": "0b88c0c4-1f3a-4e6b-9a2d-1c4d5e6f7a81",
                "relationship_type": "contains",
                "Object": {
                    "uuid": "0b88c0c4-1f3a-4e6b-9a2d-1c4d5e6f7a81",
                    "name": "registry-key-value",
                    "meta-category": "file"
                }
            },
            {
                "uuid": uuid5(
                    _TEST_UUID, "1c99d1d5-2f4b-4f7c-8b3e-2d5e6f7a8b92"
                ).__str__(),
                "object_uuid": "5ac3379c-3e74-44ba-9160-04120a00020f",
                "referenced_uuid": "1c99d1d5-2f4b-4f7c-8b3e-2d5e6f7a8b92",
                "relationship_type": "contains",
                "Object": {
                    "uuid": "1c99d1d5-2f4b-4f7c-8b3e-2d5e6f7a8b92",
                    "name": "registry-key-value",
                    "meta-category": "file"
                }
            }
        ]
    },
    {
        "name": "registry-key-value",
        "meta-category": "file",
        "description": "Registry key value object",
        "uuid": "0b88c0c4-1f3a-4e6b-9a2d-1c4d5e6f7a81",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "type": "text",
                "object_relation": "name",
                "value": "Foo"
            },
            {
                "type": "text",
                "object_relation": "data",
                "value": "qwerty"
            },
            {
                "type": "text",
                "object_relation": "data-type",
                "value": "REG_SZ"
            }
        ]
    },
    {
        "name": "registry-key-value",
        "meta-category": "file",
        "description": "Registry key value object",
        "uuid": "1c99d1d5-2f4b-4f7c-8b3e-2d5e6f7a8b92",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "type": "text",
                "object_relation": "name",
                "value": "Bar"
            },
            {
                "type": "text",
                "object_relation": "data",
                "value": "42"
            },
            {
                "type": "text",
                "object_relation": "data-type",
                "value": "REG_DWORD"
            }
        ]
    }
]

_TEST_REPORT_OBJECT = {
    "uuid": "3e76898a-fcb1-485b-ac24-d450fe8c54bc",
    "name": "report",
    "meta-category": "misc",
    "description": "Metadata used to generate an executive level report",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "11798cf8-1f53-448d-b424-e0bd7402492c",
            "type": "text",
            "object_relation": "summary",
            "value": "It is compromised"
        },
        {
            "uuid": "84a5575e-bbe4-4a55-a75d-c4a91b0d1e23",
            "type": "text",
            "object_relation": "type",
            "value": "Report"
        },
        {
            "uuid": "5742717c-7689-4440-af20-3cb44edb45cf",
            "type": "attachment",
            "object_relation": "report-file(s)",
            "value": "report.md",
            "data": "VGhyZWF0IFJlcG9ydAoKSXQgaXMgY29tcHJvbWlzZWQK"
        }
    ]
}

_TEST_SCRIPT_OBJECT = {
    "name": "script",
    "meta-category": "misc",
    "description": "Object describing a computer program written to be run in a special run-time environment.",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "language",
            "value": "Python"
        }
    ]
}

_TEST_SIGHTINGS = [
    {
        "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
        "type": "AS",
        "category": "Network activity",
        "timestamp": "1603642920",
        "value": "AS174",
        "Sighting": [
            {
                "uuid": "5125aa81-ab95-4cdf-83f9-3c467207307d",
                "date_sighting": "1603642925",
                "type": "0",
                "source": "honeypot",
                "Organisation": {
                    "uuid": "55f6ea5e-2c60-40e5-964f-47a8950d210f",
                    "name": "CIRCL"
                }
            },
            {
                "uuid": "b5b53917-1556-4476-97eb-52e179e3393e",
                "date_sighting": "1603642950",
                "type": "0",
                "Organisation": {
                    "uuid": "7b9774b7-528b-4b03-bbb8-a0dd9e546183",
                    "name": "E-Corp"
                }
            },
            {
                "uuid": "ec85cc8c-205f-4b19-8f96-73ef80d24d13",
                "date_sighting": "1603642930",
                "type": "1",
                "Organisation": {
                    "uuid": "93d5d857-822c-4c53-ae81-a05ffcbd2a90",
                    "name": "Oscorp Industries"
                }
            },
            {
                "uuid": "7ea813e5-6dd5-4241-83a7-37fb56da2d78",
                "date_sighting": "1603642940",
                "type": "1",
                "Organisation": {
                    "uuid": "91050751-c1c9-4944-a522-db6390cec15b",
                    "name": "Umbrella Corporation"
                }
            }
        ]
    },
    {
        "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
        "type": "domain",
        "category": "Network activity",
        "value": "circl.lu",
        "timestamp": "1603642920",
        "comment": "Domain test attribute",
        "to_ids": True,
        "Sighting": [
            {
                "uuid": "5533d0db-b952-4609-b82d-59017f2454fc",
                "date_sighting": "1603642925",
                "type": "0",
                "Organisation": {
                    "uuid": "55f6ea5e-2c60-40e5-964f-47a8950d210f",
                    "name": "CIRCL"
                }
            },
            {
                "uuid": "c7d12059-6a07-4423-a82a-f3bceaae33c8",
                "date_sighting": "1603642950",
                "type": "1",
                "Organisation": {
                    "uuid": "7b9774b7-528b-4b03-bbb8-a0dd9e546183",
                    "name": "E-Corp"
                }
            },
            {
                "uuid": "ec0c6809-9ccb-4201-bc47-d5ffc5ecaa88",
                "date_sighting": "1603642940",
                "type": "0",
                "Organisation": {
                    "uuid": "93d5d857-822c-4c53-ae81-a05ffcbd2a90",
                    "name": "Oscorp Industries"
                }
            },
            {
                "uuid": "3ab7497e-39f5-4a0a-b797-dc08bf80631d",
                "date_sighting": "1603642930",
                "type": "1",
                "Organisation": {
                    "uuid": "91050751-c1c9-4944-a522-db6390cec15b",
                    "name": "Umbrella Corporation"
                }
            }
        ]
    }
]

_TEST_STIX2_PATTERN_OBJECT = {
    "name": "stix2-pattern",
    "meta-category": "misc",
    "description": "An object describing a STIX pattern.",
    "uuid": "6d1e3c8a-2f4b-4a7e-9c5d-8b0f1e2a3c4d",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "7e2f4d9b-3a5c-4b8f-8d6e-9c1a2f3b4d5e",
            "type": "stix2-pattern",
            "object_relation": "stix2-pattern",
            "value": "[network-traffic:dst_port = '443' AND network-traffic:dst_ref.value = '8.8.8.8']"
        },
        {
            "uuid": "8f3a5e0c-4b6d-4c9a-9e7f-0d2b3a4c5e6f",
            "type": "text",
            "object_relation": "version",
            "value": "stix 2.1"
        },
        {
            "uuid": "9a4b6f1d-5c7e-4dab-8f8a-1e3c4b5d6f7a",
            "type": "comment",
            "object_relation": "comment",
            "value": "HTTPS traffic to the Google public DNS"
        }
    ]
}

_TEST_URL_OBJECT = {
    "name": "url",
    "meta-category": "network",
    "description": "url object describes an url along with its normalized field",
    "uuid": "5ac347ca-dac4-4562-9775-04120a00020f",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "url",
            "object_relation": "url",
            "value": "https://www.circl.lu/team"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "domain",
            "object_relation": "domain",
            "value": "circl.lu"
        },
        {
            "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
            "type": "hostname",
            "object_relation": "host",
            "value": "www.circl.lu"
        },
        {
            "uuid": "94a2b00f-bec3-4f8a-bea4-e4ccf0de776f",
            "type": "ip-dst",
            "object_relation": "ip",
            "value": "149.13.33.14"
        },
        {
            "uuid": "f2259650-bc33-4b64-a3a8-a324aa7ea6bb",
            "type": "port",
            "object_relation": "port",
            "value": "443"
        }
    ]
}

_TEST_USER_ACCOUNT_OBJECT = {
    "name": "user-account",
    "meta-category": "misc",
    "description": "Object describing an user account",
    "uuid": "5d234f25-539c-4d12-bf93-2c46a964451a",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "username",
            "value": "iglocska"
        },
        {
            "type": "text",
            "object_relation": "user-id",
            "value": "iglocska"
        },
        {
            "type": "text",
            "object_relation": "display-name",
            "value": "Code Monkey"
        },
        {
            "type": "text",
            "object_relation": "password",
            "value": "P4ssw0rd1234!"
        },
        {
            "type": "text",
            "object_relation": "group",
            "value": "viktor-fan"
        },
        {
            "type": "text",
            "object_relation": "group",
            "value": "donald-fan"
        },
        {
            "type": "text",
            "object_relation": "group-id",
            "value": "2004"
        },
        {
            "type": "text",
            "object_relation": "home_dir",
            "value": "/home/iglocska"
        },
        {
            "type": "attachment",
            "object_relation": "user-avatar",
            "value": "octocat.png"
        }
    ]
}

_TEST_VULNERABILITY_OBJECT = {
    "name": "vulnerability",
    "meta-category": "vulnerability",
    "description": "Vulnerability object describing a common vulnerability",
    "uuid": "5e579975-e9cc-46c6-a6ad-1611a964451a",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "id",
            "value": "CVE-2017-11774"
        },
        {
            "type": "float",
            "object_relation": "cvss-score",
            "value": "6.8"
        },
        {
            "type": "text",
            "object_relation": "summary",
            "value": "Microsoft Outlook allow an attacker to execute arbitrary commands"
        },
        {
            "type": "datetime",
            "object_relation": "created",
            "value": "2017-10-13T07:29:00Z"
        },
        {
            "type": "datetime",
            "object_relation": "published",
            "value": "2017-10-13T07:29:00Z"
        },
        {
            "type": "link",
            "object_relation": "references",
            "value": "http://www.securityfocus.com/bid/101098"
        },
        {
            "type": "link",
            "object_relation": "references",
            "value": "https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2017-11774"
        },
    ]
}

_TEST_WEAKNESS_OBJECT = {
    "name": "weakness",
    "meta-category": "vulnerability",
    "description": "Weakness object describing a common weakness",
    "uuid": "a1285743-3962-40e3-a824-0f21f10f3e19",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "weakness",
            "object_relation": "id",
            "value": "CWE-119"
        },
        {
            "type": "text",
            "object_relation": "description",
            "value": "The software performs operations on a memory buffer, but it can read from or write to a memory location that is outside of the intended boundary of the buffer"
        }
    ]
}

_TEST_WHOIS_OBJECT = {
    "name": "whois",
    "meta-category": "network",
    "description": "Whois records information for a domain name or an IP address.",
    "uuid": "5b0d1b61-6c00-4387-a5fa-04370a00020f",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "whois-registrar",
            "object_relation": "registrar",
            "value": "Registrar"
        },
        {
            "type": "whois-registrant-email",
            "object_relation": "registrant-email",
            "value": "registrant@email.com"
        },
        {
            "type": "whois-registrant-org",
            "object_relation": "registrant-org",
            "value": "Registrant Org"
        },
        {
            "type": "whois-registrant-name",
            "object_relation": "registrant-name",
            "value": "Registrant Name"
        },
        {
            "type": "whois-registrant-phone",
            "object_relation": "registrant-phone",
            "value": "0123456789"
        },
        {
            "type": "datetime",
            "object_relation": "creation-date",
            "value": "2017-10-01T08:00:00Z"
        },
        {
            "type": "datetime",
            "object_relation": "modification-date",
            "value": "2020-10-25T16:22:00Z"
        },
        {
            "type": "datetime",
            "object_relation": "expiration-date",
            "value": "2021-01-01T00:00:00Z"
        },
        {
            "type": "domain",
            "object_relation": "domain",
            "value": "circl.lu"
        },
        {
            "type": "hostname",
            "object_relation": "nameserver",
            "value": "www.circl.lu"
        },
        {
            "type": "ip-src",
            "object_relation": "ip-address",
            "value": "1.2.3.4"
        },
    ]
}

_TEST_X509_OBJECT = {
    "name": "x509",
    "meta-category": "network",
    "description": "x509 object describing a X.509 certificate",
    "uuid": "5ac3444e-145c-4749-8467-02550a00020f",
    "timestamp": "1603642920",
    "Attribute": [
        {
            "type": "text",
            "object_relation": "issuer",
            "value": "Issuer Name"
        },
        {
            "type": "text",
            "object_relation": "pem",
            "value": "RawCertificateInPEMFormat"
        },
        {
            "type": "text",
            "object_relation": "pubkey-info-algorithm",
            "value": "PublicKeyAlgorithm"
        },
        {
            "type": "text",
            "object_relation": "pubkey-info-exponent",
            "value": "2"
        },
        {
            "type": "text",
            "object_relation": "pubkey-info-modulus",
            "value": "C5"
        },
        {
            "type": "text",
            "object_relation": "serial-number",
            "value": "1234567890"
        },
        {
            "type": "text",
            "object_relation": "signature_algorithm",
            "value": "SHA1_WITH_RSA_ENCRYPTION"
        },
        {
            "type": "text",
            "object_relation": "subject",
            "value": "CertificateSubject"
        },
        {
            "type": "datetime",
            "object_relation": "validity-not-before",
            "value": "2020-01-01T00:00:00Z"
        },
        {
            "type": "datetime",
            "object_relation": "validity-not-after",
            "value": "2021-01-01T00:00:00Z"
        },
        {
            "type": "text",
            "object_relation": "version",
            "value": "1"
        },
        {
            "type": "x509-fingerprint-md5",
            "object_relation": "x509-fingerprint-md5",
            "value": "b2a5abfeef9e36964281a31e17b57c97"
        },
        {
            "type": "x509-fingerprint-sha1",
            "object_relation": "x509-fingerprint-sha1",
            "value": "5898fc860300e228dcd54c0b1045b5fa0dcda502"
        },
    ]
}

_CAMPAIGN_NAME_ATTRIBUTE = {
    "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
    "type": "campaign-name",
    "category": "Attribution",
    "value": "MartyMcFly",
    "timestamp": "1603642920",
    "to_ids": False
}

_INDICATOR_ATTRIBUTE = {
    "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
    "type": "domain",
    "category": "Network activity",
    "value": "circl.lu",
    "timestamp": "1603642920",
    "comment": "Domain test attribute",
    "to_ids": True
}

_NON_INDICATOR_ATTRIBUTE = {
    "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
    "type": "vulnerability",
    "category": "External analysis",
    "value": "CVE-2017-11774",
    "timestamp": "1603642920",
    "comment": "Vulnerability test attribute"
}

_OBSERVABLE_ATTRIBUTE = {
    "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
    "type": "AS",
    "category": "Network activity",
    "timestamp": "1603642920",
    "value": "AS174"
}

_INVALID_ATTRIBUTE = {
    "uuid": "11111111-1111-4111-8111-111111111111",
    "type": "ip-src"  # missing required 'value'
}

_DOMAIN_IP_OBJECT = {
    "name": "domain-ip", "meta-category": "network",
    "description": "A domain and IP address seen as a tuple",
    "uuid": "22222222-2222-4222-8222-222222222222",
    "timestamp": "1603642920",
    "Attribute": [{
        "uuid": "33333333-3333-4333-8333-333333333333",
        "type": "domain", "object_relation": "domain",
        "value": "circl.lu"
    }]
}


def _populate_attributes(attribute: dict):
    if 'uuid' in attribute:
        yield from attribute.items()
    else:
        for key, value in attribute.items():
            if key == 'value':
                yield 'uuid', uuid5(_TEST_UUID, str(value)).__str__()
            yield key, value


def _populate_object(misp_object: dict):
    for key, value in misp_object.items():
        if key == 'Attribute':
            yield key, [
                dict(_populate_attributes(attribute)) for attribute in value
            ]
            continue
        yield key, value

def get_indicator_attribute():
    return deepcopy(_INDICATOR_ATTRIBUTE)


def get_invalid_attribute():
    return deepcopy(_INVALID_ATTRIBUTE)


def get_domain_ip_object():
    return deepcopy(_DOMAIN_IP_OBJECT)


################################################################################
#                               BASE EVENT TESTS                               #
################################################################################

def get_base_event():
    return deepcopy(_BASE_EVENT)


def get_event_with_analyst_data():
    event = deepcopy(_BASE_EVENT)
    event['Event'].update(deepcopy(_TEST_EVENT_WITH_ANALYST_DATA))
    return event


def get_event_with_attribute_confidence_tags():
    tags = [
        {'name': 'tlp:white'},
        {"name": 'misp:confidence-level="completely-confident"'},
        {"name": 'misp:confidence-level="fairly-confident"'}
    ]
    event = deepcopy(_BASE_EVENT)
    event['Event']['Tag'] = deepcopy(tags)
    attributes = [
        deepcopy(_INDICATOR_ATTRIBUTE),
        deepcopy(_CAMPAIGN_NAME_ATTRIBUTE),
        deepcopy(_NON_INDICATOR_ATTRIBUTE),
        deepcopy(_OBSERVABLE_ATTRIBUTE)
    ]
    for attribute in attributes:
        attribute['Tag'] = deepcopy(tags)
    event['Event']['Attribute'] = attributes
    return event


def get_event_with_escaped_values_v20():
    event = deepcopy(_EVENT_FOR_ESCAPING_TESTS)
    with open(_TESTFILES_PATH / 'malware_sample.zip', 'rb') as f:
        event['Event']['Attribute'][22]['data'] = b64encode(f.read()).decode()
    return event


def get_event_with_escaped_values_v21():
    event = deepcopy(_EVENT_FOR_ESCAPING_TESTS)
    with open(_TESTFILES_PATH / 'malware_sample.zip', 'rb') as f:
        event['Event']['Attribute'][22]['data'] = b64encode(f.read()).decode()
    event['Event']['Attribute'].append(
        {
            "uuid": "f3745b11-2b82-4798-80ba-d32c506135ec",
            "type": "email-message-id",
            "category": "Payload delivery",
            "value": "'1234'",
            "timestamp": "1603642920",
            "to_ids": True
        }
    )
    return event


def get_event_with_object_confidence_tags():
    tags = [
        {'name': 'tlp:white'},
        {'name': 'misp:confidence-level="confidence-cannot-be-evaluated"'},
        {'name': 'misp:confidence-level="usually-confident"'}
    ]
    event = deepcopy(_BASE_EVENT)
    event['Event']['Tag'] = deepcopy(tags)
    ip_port_object = dict(_populate_object(_TEST_IP_PORT_OBJECT))
    ip_port_object['Attribute'][0]['to_ids'] = True
    misp_objects = [
        ip_port_object,
        dict(_populate_object(_TEST_COURSE_OF_ACTION_OBJECT)),
        dict(_populate_object(_TEST_ASN_OBJECT))
    ]
    for misp_object in misp_objects:
        for attribute, tag in zip(misp_object['Attribute'][:3], tags):
            attribute['Tag'] = [tag]
    event['Event']['Object'] = misp_objects
    return event


def get_event_with_tags():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Tag'] = [
        {"name": "tlp:white"},
        {"name": 'misp:tool="misp2stix"'},
        {"name": 'misp-galaxy:mitre-attack-pattern="Code Signing - T1116"'},
        {"name": 'misp-galaxy:mitre-attack-pattern="Access Token Manipulation - T1134"'}
    ]
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_ATTACK_PATTERN_GALAXY)
    ]
    return event


def get_event_with_tlp2_tags():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Tag'] = [
        {"name": "tlp:clear"},
        {"name": "tlp:amber+strict"}
    ]
    event['Event']['Attribute'] = [
        {
            "uuid": "ad0c96f5-cef3-412c-be28-6939e0f566ed",
            "type": "ip-src",
            "category": "Network activity",
            "timestamp": "1603642920",
            "to_ids": True,
            "value": "203.0.113.0",
            "Tag": [{"name": "tlp:clear"}]
        }
    ]
    return event


def get_published_event():
    base_event = deepcopy(_BASE_EVENT)
    base_event['Event']['date'] = '2020-10-25'
    base_event['Event']['timestamp'] = '1603642920'
    base_event['Event']['published'] = True
    base_event['Event']['publish_timestamp'] = "1603642920"
    return base_event


################################################################################
#                                GALAXIES TESTS                                #
################################################################################

def get_event_with_attack_pattern_galaxy():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_ATTACK_PATTERN_GALAXY)
    ]
    return event


def _event_with_cluster_tag_names_by_uuid(
        galaxy: dict, on_event: bool, on_records: bool) -> dict:
    # A galaxy cluster made on a MISP instance has a tag naming it by its
    # uuid, not by its value: here on the event, an attribute and an
    # object's attribute, or on the event or the records alone
    galaxy = deepcopy(galaxy)
    cluster = galaxy['GalaxyCluster'][0]
    cluster['tag_name'] = f'misp-galaxy:{galaxy["type"]}="{cluster["uuid"]}"'
    attribute = deepcopy(_NON_INDICATOR_ATTRIBUTE)
    misp_object = dict(_populate_object(_TEST_ASN_OBJECT))
    event = deepcopy(_BASE_EVENT)
    records = [event['Event']] if on_event else []
    if on_records:
        records.extend((attribute, misp_object['Attribute'][0]))
    for record in records:
        record['Galaxy'] = [deepcopy(galaxy)]
        record['Tag'] = [{'name': cluster['tag_name']}]
    event['Event']['Attribute'] = [attribute]
    event['Event']['Object'] = [misp_object]
    return event


def get_event_with_cluster_tag_names_by_uuid(
        on_event: bool = True, on_records: bool = True):
    return _event_with_cluster_tag_names_by_uuid(
        _TEST_THREAT_ACTOR_GALAXY, on_event, on_records
    )


def get_event_with_unmapped_cluster_tag_names_by_uuid():
    # The same cluster tag, on the event and the records, for a galaxy type
    # with no STIX mapping
    return _event_with_cluster_tag_names_by_uuid(
        _TEST_TEA_MATRIX_GALAXY, True, True
    )


def get_event_with_legacy_cluster_tag_names_by_uuid():
    # The same cluster tag, on the event and the records, for a cluster of a
    # Legacy STIX Galaxy
    legacy_event = get_event_with_custom_malware_galaxy('2.1')
    return _event_with_cluster_tag_names_by_uuid(
        legacy_event['Event']['Galaxy'][0], True, True
    )


def get_events_sharing_a_cluster_tag_name_by_uuid():
    # Two events whose attributes hold the same cluster, which the first
    # event holds itself as well
    shared = get_event_with_cluster_tag_names_by_uuid()
    records_only = get_event_with_cluster_tag_names_by_uuid(on_event=False)
    records_only['Event']['uuid'] = '6b9b7ec4-6a84-4ad1-8e44-4e8c3a1d9f5b'
    records_only['Event']['Attribute'][0]['uuid'] = (
        'c0a3f5d2-8e71-4b9a-9d6e-2f4b8a1c7e30'
    )
    del records_only['Event']['Object']
    return shared, records_only


def get_event_with_cluster_tags_on_a_pair_attribute():
    # An attribute exported as an Observed Data and an Indicator, holding a
    # cluster tagged by its uuid, one tagged by its value and one of a galaxy
    # type with no STIX mapping, next to a marking and a plain tag
    threat_actor = deepcopy(_TEST_THREAT_ACTOR_GALAXY)
    by_uuid = threat_actor['GalaxyCluster'][0]
    by_uuid['tag_name'] = f'misp-galaxy:threat-actor="{by_uuid["uuid"]}"'
    malware = deepcopy(_TEST_MALWARE_GALAXY)
    by_value = malware['GalaxyCluster'][0]
    by_value['tag_name'] = f'misp-galaxy:mitre-malware="{by_value["value"]}"'
    attribute = deepcopy(_INDICATOR_ATTRIBUTE)
    attribute['Galaxy'] = [
        threat_actor, malware, deepcopy(_TEST_TEA_MATRIX_GALAXY)
    ]
    attribute['Tag'] = [
        {'name': by_uuid['tag_name']},
        {'name': by_value['tag_name']},
        {'name': 'misp-galaxy:tea-matrix="Milk in tea"'},
        {'name': 'tlp:white'},
        {'name': 'admiralty-scale:source-reliability="a"'}
    ]
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [attribute]
    return event


def get_event_with_cluster_tags_of_an_unmapped_galaxy():
    # An event holding two clusters of a galaxy type with no STIX mapping, one
    # tagged by its uuid and one by its value, next to a plain tag
    galaxy = deepcopy(_TEST_TEA_MATRIX_GALAXY)
    by_uuid = galaxy['GalaxyCluster'][0]
    by_uuid['tag_name'] = f'misp-galaxy:tea-matrix="{by_uuid["uuid"]}"'
    by_value = deepcopy(by_uuid)
    by_value.update(
        {
            'uuid': 'e8456520-033d-4411-85ac-f72daad0ac1f',
            'value': 'Sugar in tea',
            'description': 'Sugar in tea',
            'tag_name': 'misp-galaxy:tea-matrix="Sugar in tea"'
        }
    )
    galaxy['GalaxyCluster'].append(by_value)
    event = deepcopy(_BASE_EVENT)
    event['Event']['Galaxy'] = [galaxy]
    event['Event']['Tag'] = [
        {'name': by_uuid['tag_name']},
        {'name': by_value['tag_name']},
        {'name': 'admiralty-scale:source-reliability="a"'}
    ]
    return event


def get_event_with_a_producer_cluster_on_an_attribute():
    # An attribute holding a producer galaxy cluster that names the
    # organisation the event comes from, tagged as the import tags the event
    # with its producer
    galaxy = deepcopy(_TEST_TEA_MATRIX_GALAXY)
    galaxy.update(
        {
            'uuid': '5a7b8c4e-2d1f-4e6a-9b3c-8f0e1d2c3b4a',
            'name': 'Producer',
            'type': 'producer',
            'description': 'Producer'
        }
    )
    cluster = galaxy['GalaxyCluster'][0]
    cluster.update(
        {
            'uuid': '9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6b',
            'type': 'producer',
            'value': 'MISP-Project',
            'description': 'MISP-Project',
            'tag_name': 'misp-galaxy:producer="MISP-Project"'
        }
    )
    attribute = deepcopy(_NON_INDICATOR_ATTRIBUTE)
    attribute['Galaxy'] = [galaxy]
    attribute['Tag'] = [{'name': cluster['tag_name']}]
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [attribute]
    return event


def get_event_with_course_of_action_galaxy():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_COURSE_OF_ACTION_GALAXY)
    ]
    return event


def get_event_with_custom_attack_pattern_galaxy(version: str):
    event = deepcopy(_BASE_EVENT)
    custom_galaxy = deepcopy(_TEST_CUSTOM_ATTACK_PATTERN_GALAXY)
    custom_galaxy['GalaxyCluster'][0]['type'] = f'stix-{version}-attack-pattern'
    custom_galaxy.update(
        {
            'type': f'stix-{version}-attack-pattern',
            'name': f'STIX {version} Attack Pattern'
        }
    )
    event['Event']['Galaxy'] = [custom_galaxy]
    return event


def get_event_with_custom_campaign_galaxy(version: str):
    event = deepcopy(_BASE_EVENT)
    custom_galaxy = deepcopy(_TEST_CUSTOM_CAMPAIGN_GALAXY)
    custom_galaxy['GalaxyCluster'][0]['type'] = f'stix-{version}-campaign'
    custom_galaxy.update(
        {
            'type': f'stix-{version}-campaign',
            'name': f'STIX {version} Campaign'
        }
    )
    event['Event']['Galaxy'] = [custom_galaxy]
    return event


def get_event_with_custom_course_of_action_galaxy(version: str):
    event = deepcopy(_BASE_EVENT)
    custom_galaxy = deepcopy(_TEST_CUSTOM_COURSE_OF_ACTION_GALAXY)
    custom_galaxy['GalaxyCluster'][0]['type'] = f'stix-{version}-course-of-action'
    custom_galaxy.update(
        {
            'type': f'stix-{version}-course-of-action',
            'name': f'STIX {version} Course of Action'
        }
    )
    event['Event']['Galaxy'] = [custom_galaxy]
    return event


def get_event_with_custom_galaxy():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_TEA_MATRIX_GALAXY)
    ]
    return event


def get_event_with_custom_intrusion_set_galaxy(version: str):
    event = deepcopy(_BASE_EVENT)
    custom_galaxy = deepcopy(_TEST_CUSTOM_INTRUSION_SET_GALAXY)
    custom_galaxy['GalaxyCluster'][0]['type'] = f'stix-{version}-intrusion-set'
    custom_galaxy.update(
        {
            'type': f'stix-{version}-intrusion-set',
            'name': f'STIX {version} Intrusion Set'
        }
    )
    event['Event']['Galaxy'] = [custom_galaxy]
    return event


def get_event_with_custom_location_galaxy():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_CUSTOM_LOCATION_GALAXY)
    ]
    return event


def get_event_with_custom_malware_galaxy(version: str):
    event = deepcopy(_BASE_EVENT)
    custom_galaxy = deepcopy(_TEST_CUSTOM_MALWARE_GALAXY)
    cluster = custom_galaxy['GalaxyCluster'][0]
    cluster['type'] = f'stix-{version}-malware'
    custom_galaxy.update(
        {
            'type': f'stix-{version}-malware',
            'name': f'STIX {version} Malware'
        }
    )
    if version == '2.1':
        cluster['meta'] = {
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
            "first_seen": "2020-10-25T16:22:00Z",
            "implementation_languages": [
                "c++"
            ],
            "is_family": True,
            "malware_types": [
                "backdoor",
                "dropper",
                "remote-access-trojan"
            ]
        }
        event['Event']['Galaxy'] = [custom_galaxy]
        return event
    cluster['meta'] = {
        'labels': [
            'backdoor',
            'dropper',
            'remote-access-trojan'
        ]
    }
    event['Event']['Galaxy'] = [custom_galaxy]
    return event


def get_event_with_custom_threat_actor_galaxy(version: str):
    event = deepcopy(_BASE_EVENT)
    custom_galaxy = deepcopy(_TEST_CUSTOM_THREAT_ACTOR_GALAXY)
    cluster = custom_galaxy['GalaxyCluster'][0]
    cluster['type'] = f'stix-{version}-threat-actor'
    custom_galaxy.update(
        {
            'type': f'stix-{version}-threat-actor',
            'name': f'STIX {version} Threat Actor'
        }
    )
    field = 'threat_actor_types' if version == '2.1' else 'labels'
    cluster['meta'][field] = ["nation-state", "spy"]
    event['Event']['Galaxy'] = [custom_galaxy]
    return event


def get_event_with_custom_tool_galaxy(version: str):
    event = deepcopy(_BASE_EVENT)
    custom_galaxy = deepcopy(_TEST_CUSTOM_TOOL_GALAXY)
    cluster = custom_galaxy['GalaxyCluster'][0]
    cluster['type'] = f'stix-{version}-tool'
    custom_galaxy.update(
        {
            'type': f'stix-{version}-tool',
            'name': f'STIX {version} Tool'
        }
    )
    field = 'tool_types' if version == '2.1' else 'labels'
    cluster['meta'][field] = ["credential-exploitation"]
    event['Event']['Galaxy'] = [custom_galaxy]
    return event


def get_event_with_custom_vulnerability_galaxy(version: str):
    event = deepcopy(_BASE_EVENT)
    custom_galaxy = deepcopy(_TEST_CUSTOM_VULNERABILITY_GALAXY)
    custom_galaxy['GalaxyCluster'][0]['type'] = f'stix-{version}-vulnerability'
    custom_galaxy.update(
        {
            'type': f'stix-{version}-vulnerability',
            'name': f'STIX {version} Vulnerability'
        }
    )
    event['Event']['Galaxy'] = [custom_galaxy]
    return event


def get_event_with_galaxies_with_first_and_last_seen():
    # `first_seen` / `last_seen` meta on the four galaxy types whose STIX 2.1
    # object has no such property, and on an Intrusion Set, which has both
    event = deepcopy(_BASE_EVENT)
    galaxies = []
    for galaxy, first_seen in (
            (_TEST_ATTACK_PATTERN_GALAXY, '2017-05-31T21:30:00Z'),
            (_TEST_TOOL_GALAXY, '2017-05-31T21:32:00Z'),
            (_TEST_VULNERABILITY_GALAXY, '2015-01-27T00:00:00Z'),
            (_TEST_CUSTOM_LOCATION_GALAXY, '1995-01-01T00:00:00Z'),
            (_TEST_INTRUSION_SET_GALAXY, '2015-12-01T00:00:00Z')):
        galaxy = deepcopy(galaxy)
        galaxy['GalaxyCluster'][0]['meta'].update(
            {'first_seen': [first_seen], 'last_seen': ['2020-10-25T16:22:00Z']}
        )
        galaxies.append(galaxy)
    event['Event']['Galaxy'] = galaxies
    return event


def get_event_with_galaxies_with_first_and_last_seen_as_only_leftovers():
    # `first_seen` / `last_seen` as the only meta no STIX 2.0 property maps,
    # on the five galaxy types whose STIX 2.0 object has no such property,
    # and on an Intrusion Set, which has both
    event = deepcopy(_BASE_EVENT)
    galaxies = []
    for galaxy, leftovers, first_seen in (
            (_TEST_ATTACK_PATTERN_GALAXY, ('mitre_platforms',),
             '2017-05-31T21:30:00Z'),
            (_TEST_MALWARE_GALAXY, ('mitre_platforms',),
             '2007-01-01T00:00:00Z'),
            (_TEST_THREAT_ACTOR_GALAXY, ('cfr-type-of-incident',),
             '2013-01-01T00:00:00Z'),
            (_TEST_TOOL_GALAXY, ('mitre_platforms', 'synonyms'),
             '2017-05-31T21:32:00Z'),
            (_TEST_VULNERABILITY_GALAXY, (), '2015-01-27T00:00:00Z'),
            (_TEST_INTRUSION_SET_GALAXY, (), '2015-12-01T00:00:00Z')):
        galaxy = deepcopy(galaxy)
        meta = galaxy['GalaxyCluster'][0]['meta']
        for key in leftovers:
            del meta[key]
        meta.update(
            {'first_seen': [first_seen], 'last_seen': ['2020-10-25T16:22:00Z']}
        )
        galaxies.append(galaxy)
    event['Event']['Galaxy'] = galaxies
    return event


def get_event_with_intrusion_set_galaxy():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_INTRUSION_SET_GALAXY)
    ]
    return event


def get_event_with_location_galaxies():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_COUNTRY_GALAXY),
        deepcopy(_TEST_REGION_GALAXY)
    ]
    return event


def get_event_with_malformed_region_galaxy():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_MALFORMED_REGION_GALAXY)
    ]
    return event


def get_event_with_malware_galaxy():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_MALWARE_GALAXY)
    ]
    return event


def get_event_with_region_galaxy_without_description():
    event = deepcopy(_BASE_EVENT)
    galaxy = deepcopy(_TEST_REGION_GALAXY)
    cluster = galaxy['GalaxyCluster'][0]
    del cluster['description']
    event['Event']['Galaxy'] = [galaxy]
    event['Event']['Tag'] = [
        {'name': f'misp-galaxy:region="{cluster["value"]}"'}
    ]
    return event


def get_event_with_sector_galaxy():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_SECTOR_GALAXY)
    ]
    return event


def get_attributes_collection_with_sector_galaxy():
    return {
        'Attribute': [deepcopy(_INDICATOR_ATTRIBUTE)],
        'Galaxy': [deepcopy(_TEST_SECTOR_GALAXY)]
    }


def get_attributes_collection_with_custom_galaxy():
    # The event-level galaxy of an attributes collection has no timestamp
    return {
        'Attribute': [deepcopy(_INDICATOR_ATTRIBUTE)],
        'Galaxy': [deepcopy(_TEST_TEA_MATRIX_GALAXY)]
    }


def get_attributes_collection_with_meta_less_galaxies():
    galaxies = []
    for galaxy in (
            _TEST_ATTACK_PATTERN_GALAXY, _TEST_COURSE_OF_ACTION_GALAXY,
            _TEST_INTRUSION_SET_GALAXY, _TEST_MALWARE_GALAXY,
            _TEST_SECTOR_GALAXY, _TEST_THREAT_ACTOR_GALAXY, _TEST_TOOL_GALAXY,
            _TEST_VULNERABILITY_GALAXY, _TEST_COUNTRY_GALAXY,
            _TEST_REGION_GALAXY):
        galaxy = deepcopy(galaxy)
        for cluster in galaxy['GalaxyCluster']:
            cluster.pop('meta', None)
        galaxies.append(galaxy)
    return {
        'Attribute': [deepcopy(_INDICATOR_ATTRIBUTE)],
        'Galaxy': galaxies
    }


def get_attributes_collection_with_meta_less_acs_marking():
    return {
        'Attribute': [deepcopy(_INDICATOR_ATTRIBUTE)],
        'Galaxy': [deepcopy(_TEST_ACS_MARKING_GALAXY)]
    }


def get_event_with_acs_marking_galaxy():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Galaxy'] = [deepcopy(_TEST_ACS_MARKING_GALAXY)]
    return event


def _in_stix_galaxy(legacy_event: dict) -> dict:
    # The clusters of a Legacy STIX Galaxy event in the STIX Galaxy of the
    # same type, as the STIX 2 import makes them: the galaxy as misp-galaxy
    # ships it, the STIX version the legacy type names as `spec_version` meta,
    # and the tag naming each cluster by its uuid
    event = deepcopy(legacy_event)
    galaxy = event['Event']['Galaxy'][0]
    _, spec_version, object_type = galaxy['type'].split('-', 2)
    galaxy_type = f'stix-{object_type}'
    galaxy.update(
        {
            'type': galaxy_type,
            'name': galaxy['name'].replace(f'{spec_version} ', ''),
            'uuid': _SHIPPED_GALAXY_UUIDS[galaxy_type]
        }
    )
    for cluster in galaxy['GalaxyCluster']:
        cluster['type'] = galaxy_type
        cluster.setdefault('meta', {})['spec_version'] = spec_version
        cluster['tag_name'] = f'misp-galaxy:{galaxy_type}="{cluster["uuid"]}"'
    return event


def get_event_with_stix_acs_marking_galaxy():
    return _in_stix_galaxy(get_event_with_acs_marking_galaxy())


def get_event_with_stix_attack_pattern_galaxy(version: str):
    return _in_stix_galaxy(
        get_event_with_custom_attack_pattern_galaxy(version)
    )


def get_event_with_stix_campaign_galaxy(version: str):
    return _in_stix_galaxy(get_event_with_custom_campaign_galaxy(version))


def get_event_with_stix_course_of_action_galaxy(version: str):
    return _in_stix_galaxy(
        get_event_with_custom_course_of_action_galaxy(version)
    )


def get_event_with_stix_intrusion_set_galaxy(version: str):
    return _in_stix_galaxy(get_event_with_custom_intrusion_set_galaxy(version))


def get_event_with_stix_location_galaxy():
    return _in_stix_galaxy(get_event_with_custom_location_galaxy())


def get_event_with_stix_malware_galaxy(version: str):
    return _in_stix_galaxy(get_event_with_custom_malware_galaxy(version))


def get_event_with_stix_threat_actor_galaxy(version: str):
    return _in_stix_galaxy(get_event_with_custom_threat_actor_galaxy(version))


def get_event_with_stix_tool_galaxy(version: str):
    return _in_stix_galaxy(get_event_with_custom_tool_galaxy(version))


def get_event_with_stix_vulnerability_galaxy(version: str):
    return _in_stix_galaxy(get_event_with_custom_vulnerability_galaxy(version))


def get_event_with_threat_actor_galaxy():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_THREAT_ACTOR_GALAXY)
    ]
    return event


def get_event_with_colliding_galaxy_meta_keys():
    # Two meta keys that differ only in case fold to one custom property name:
    # the export keeps the last value and warns about the first.
    event = deepcopy(_BASE_EVENT)
    galaxy = deepcopy(_TEST_THREAT_ACTOR_GALAXY)
    galaxy['GalaxyCluster'][0]['meta'].update(
        {'TTP': ['spear phishing'], 'ttp': ['watering hole']}
    )
    event['Event']['Galaxy'] = [galaxy]
    return event


def get_event_with_galaxy_meta_keys_outside_the_charset():
    # Leftover meta keys the custom property name fold changes: upper case,
    # `:`, space, and the `-` of `cfr-type-of-incident` the base cluster
    # already carries. `target_category` is the control: the fold leaves it
    # as it is, so the channel does not list it - even though
    # `dash_meta_fields` lists the name it folds to.
    event = deepcopy(_BASE_EVENT)
    galaxy = deepcopy(_TEST_THREAT_ACTOR_GALAXY)
    galaxy['GalaxyCluster'][0]['meta'].update(
        {
            'Capital': 'Tehran',
            'origin:Storm-0558': ['China'],
            'Procedure Examples': ['Spear phishing'],
            'target_category': ['Government']
        }
    )
    event['Event']['Galaxy'] = [galaxy]
    return event


def get_event_with_galaxy_meta_key_folding_to_the_channel():
    # A meta key whose folded name is the channel's own property name. The
    # channel owns it - handing it a meta value would destroy the spelling
    # record of every other key - so the key is dropped with a warning, not a
    # traceback. `cfr-type-of-incident` is there to be the record it protects.
    event = deepcopy(_BASE_EVENT)
    galaxy = deepcopy(_TEST_THREAT_ACTOR_GALAXY)
    galaxy['GalaxyCluster'][0]['meta']['Original Names'] = ['not a spelling']
    event['Event']['Galaxy'] = [galaxy]
    return event


def get_event_with_galaxy_meta_key_with_no_value():
    # A meta key MISP holds no value for, which the fold would change
    event = deepcopy(_BASE_EVENT)
    galaxy = deepcopy(_TEST_THREAT_ACTOR_GALAXY)
    galaxy['GalaxyCluster'][0]['meta']['No Value'] = []
    event['Event']['Galaxy'] = [galaxy]
    return event


def get_event_with_galaxy_meta_key_the_extension_escapes():
    # A meta key whose fold ends with a suffix the base schema of a STIX 2.1
    # extension body types as hex: the only one the galaxy corpus has
    event = deepcopy(_BASE_EVENT)
    galaxy = deepcopy(_TEST_THREAT_ACTOR_GALAXY)
    galaxy['GalaxyCluster'][0]['meta']['origin:Temp.Hex'] = ['China']
    event['Event']['Galaxy'] = [galaxy]
    return event


def get_event_with_custom_galaxy_meta_keys_outside_the_dictionary_charset():
    # An `x_misp_meta` key a STIX dictionary cannot carry as MISP spells it
    # (§2.3 allows `-` and case, not `:`), next to the two the base cluster has
    event = deepcopy(_BASE_EVENT)
    galaxy = deepcopy(_TEST_TEA_MATRIX_GALAXY)
    galaxy['GalaxyCluster'][0]['meta']['origin:Storm-0558'] = ['China']
    event['Event']['Galaxy'] = [galaxy]
    return event


def get_event_with_tool_galaxy():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_TOOL_GALAXY)
    ]
    return event


def get_event_with_vulnerability_galaxy():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_VULNERABILITY_GALAXY)
    ]
    return event


################################################################################
#                               ATTRIBUTES TESTS                               #
################################################################################

_BTC_ATTRIBUTE = {
    "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
    "type": "btc",
    "category": "Financial fraud",
    "value": "1E38kt7ryhbRXUzbam6iQ6sd93VHUUdjEE",
    "timestamp": "1603642920",
    "comment": "Btc test attribute",
    "to_ids": True
}

_EMAIL_DESTINATION_ATTRIBUTE = {
    "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
    "type": "email-dst",
    "category": "Payload delivery",
    "value": "dst@email.test",
    "timestamp": "1603642920",
    "comment": "Destination email address test attribute",
    "to_ids": True
}

_EMAIL_MESSAGE_ID_ATTRIBUTE = {
    "uuid": "f3745b11-2b82-4798-80ba-d32c506135ec",
    "type": "email-message-id",
    "category": "Payload delivery",
    "value": "1234",
    "timestamp": "1603642920"
}

_EMAIL_REPLY_TO_ATTRIBUTE = {
    "uuid": "94a2b00f-bec3-4f8a-bea4-e4ccf0de776f",
    "type": "email-reply-to",
    "category": "Payload delivery",
    "value": "reply-to@email.test",
    "timestamp": "1603642920"
}

_EMAIL_SOURCE_ATTRIBUTE = {
    "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
    "type": "email-src",
    "category": "Payload delivery",
    "value": "src@email.test",
    "timestamp": "1603642920",
    "comment": "Source email address test attribute",
    "to_ids": True
}

_EMAIL_SUBJECT_ATTRIBUTE = {
    "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
    "type": "email-subject",
    "category": "Payload delivery",
    "value": "Test Subject",
    "timestamp": "1603642920"
}

_EMAIL_X_MAILER_ATTRIBUTE = {
    "uuid": "f09d8496-e2ba-4250-878a-bec9b85c7e96",
    "type": "email-x-mailer",
    "category": "Payload delivery",
    "value": "Email X-Mailer test",
    "timestamp": "1603642920"
}

_HTTP_METHOD_ATTRIBUTE = {
    "uuid": "d94bdd2c-3603-4044-8b70-20090e7526ad",
    "type": "http-method",
    "category": "Network activity",
    "value": "POST",
    "timestamp": "1603642920",
    "to_ids": False
}

_IBAN_ATTRIBUTE = {
    "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
    "type": "iban",
    "category": "Financial fraud",
    "value": "LU1234567890ABCDEF1234567890",
    "timestamp": "1603642920",
    "comment": "IBAN test attribute",
    "to_ids": True
}

_PORT_ATTRIBUTE = {
    "uuid": "1af096a0-efa1-4331-9300-a6b5eb4df2e6",
    "type": "port",
    "category": "Network activity",
    "value": "8443",
    "timestamp": "1603642920",
    "to_ids": False
}

_SIZE_IN_BYTES_ATTRIBUTE = {
    "uuid": "8be8065b-ca71-4210-976e-2804665a502d",
    "type": "size-in-bytes",
    "value": "1234",
    "category": "Other",
    "timestamp": "1603642920",
    "to_ids": False
}

_USER_AGENT_ATTRIBUTE = {
    "uuid": "f0b5b638-81b4-4509-bd40-1e114955caf4",
    "type": "user-agent",
    "category": "Network activity",
    "value": "Mozilla Firefox",
    "timestamp": "1603642920",
    "comment": "User-agent test attribute",
    "to_ids": False
}


def get_indicator_attribute_with_galaxy():
    attribute = deepcopy(_INDICATOR_ATTRIBUTE)
    attribute['Galaxy'] = [
        deepcopy(_TEST_ATTACK_PATTERN_GALAXY),
        deepcopy(_TEST_COURSE_OF_ACTION_GALAXY)
    ]
    return attribute


def get_indicator_attribute_with_location_galaxy():
    attribute = deepcopy(_INDICATOR_ATTRIBUTE)
    attribute['Galaxy'] = [deepcopy(_TEST_COUNTRY_GALAXY)]
    return attribute


def get_indicator_attribute_with_threat_actor_galaxy():
    attribute = deepcopy(_INDICATOR_ATTRIBUTE)
    attribute['Galaxy'] = [deepcopy(_TEST_THREAT_ACTOR_GALAXY)]
    attribute['Tag'] = [
        {'name': 'tlp:white'},
        {'name': 'misp-galaxy:threat-actor="Cutting Kitten"'}
    ]
    return attribute


def get_embedded_indicator_attribute_galaxy():
    attribute = get_indicator_attribute_with_galaxy()
    attribute['Galaxy'].append(deepcopy(_TEST_TEA_MATRIX_GALAXY))
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [attribute]
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_MALWARE_GALAXY),
        deepcopy(_TEST_TEA_MATRIX_GALAXY)
    ]
    return event


def get_embedded_non_indicator_attribute_galaxy():
    attribute = deepcopy(_NON_INDICATOR_ATTRIBUTE)
    attribute['Galaxy'] = [
        deepcopy(_TEST_ATTACK_PATTERN_GALAXY),
        deepcopy(_TEST_COURSE_OF_ACTION_GALAXY)
    ]
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [attribute]
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_COURSE_OF_ACTION_GALAXY),
        deepcopy(_TEST_MALWARE_GALAXY)
    ]
    return event


def get_embedded_observable_attribute_galaxy():
    attribute = deepcopy(_OBSERVABLE_ATTRIBUTE)
    attribute['Galaxy'] = [
        deepcopy(_TEST_ATTACK_PATTERN_GALAXY)
    ]
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [attribute]
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_MALWARE_GALAXY)
    ]
    return event


def get_embedded_threat_actor_attribute_galaxy():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        get_indicator_attribute_with_threat_actor_galaxy()
    ]
    return event


def get_event_with_as_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_OBSERVABLE_ATTRIBUTE)
    ]
    return event


def get_event_with_attachment_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "attachment",
            "category": "Payload delivery",
            "value": "attachment.test",
            "data": "ZWNobyAiREFOR0VST1VTIE1BTFdBUkUiIAoK",
            "timestamp": "1603642920"
        }
    ]
    return event


def get_event_with_campaign_name_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_CAMPAIGN_NAME_ATTRIBUTE)
    ]
    return event


def get_event_with_stix1_custom_attributes():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_BTC_ATTRIBUTE),
        deepcopy(_IBAN_ATTRIBUTE),
        {
            "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
            "type": "phone-number",
            "category": "Person",
            "value": "0123456789"
        },
        {
            "uuid": "94a2b00f-bec3-4f8a-bea4-e4ccf0de776f",
            "type": "passport-number",
            "category": "Person",
            "value": "ABA9875413"
        },
    ]
    return event


def get_event_with_stix2_custom_attributes():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_BTC_ATTRIBUTE),
        deepcopy(_IBAN_ATTRIBUTE),
        deepcopy(_HTTP_METHOD_ATTRIBUTE),
        deepcopy(_PORT_ATTRIBUTE),
        deepcopy(_SIZE_IN_BYTES_ATTRIBUTE),
        deepcopy(_USER_AGENT_ATTRIBUTE)
    ]
    return event


def get_event_with_domain_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_INDICATOR_ATTRIBUTE)
    ]
    return event


def get_event_with_domain_ip_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "domain|ip",
            "category": "Network activity",
            "value": "circl.lu|149.13.33.14",
            "timestamp": "1603642920",
            "comment": "Domain|ip test attribute",
            "to_ids": True
        }
    ]
    return event


def get_event_with_email_attachment_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "email-attachment",
            "category": "Payload delivery",
            "value": "email_attachment.test",
            "timestamp": "1603642920",
            "comment": "Email attachment test attribute",
            "to_ids": True
        }
    ]
    return event


def get_event_with_email_attributes():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_EMAIL_SOURCE_ATTRIBUTE),
        deepcopy(_EMAIL_DESTINATION_ATTRIBUTE),
        deepcopy(_EMAIL_SUBJECT_ATTRIBUTE),
        deepcopy(_EMAIL_REPLY_TO_ATTRIBUTE),
        deepcopy(_EMAIL_MESSAGE_ID_ATTRIBUTE),
        deepcopy(_EMAIL_X_MAILER_ATTRIBUTE),
        {
            "uuid": "30c728ce-4ee4-4dc4-b7f6-ae4e900f4aa9",
            "type": "email-mime-boundary",
            "category": "Payload delivery",
            "value": "----=_NextPart_001_1F9B_01D27892.CB6A37E0",
            "timestamp": "1603642920"
        }
    ]
    return event


def get_event_with_email_address_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "email",
            "category": "Payload delivery",
            "value": "address@email.test",
            "timestamp": "1603642920",
            'to_ids': True
        }
    ]
    return event


def get_event_with_email_body_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "email-body",
            "category": "Payload delivery",
            "value": "Email body test",
            "timestamp": "1603642920"
        }
    ]
    return event


def get_event_with_email_destination_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_EMAIL_DESTINATION_ATTRIBUTE)
    ]
    return event


def get_event_with_email_header_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "email-header",
            "category": "Payload delivery",
            "value": "from mail.example.com ([198.51.100.3]) by smtp.gmail.com",
            "timestamp": "1603642920"
        }
    ]
    return event


def get_event_with_email_message_id_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_EMAIL_MESSAGE_ID_ATTRIBUTE)
    ]
    return event


def get_event_with_email_reply_to_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_EMAIL_REPLY_TO_ATTRIBUTE)
    ]
    return event


def get_event_with_email_source_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_EMAIL_SOURCE_ATTRIBUTE)
    ]
    return event


def get_event_with_email_x_mailer_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_EMAIL_X_MAILER_ATTRIBUTE)
    ]
    return event


def get_event_with_email_subject_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_EMAIL_SUBJECT_ATTRIBUTE)
    ]
    return event


def get_event_with_event_report():
    event = deepcopy(_BASE_EVENT)
    event['Event'].update(deepcopy(_TEST_EVENT_REPORT))
    with open(_TESTFILES_PATH / 'google_screenshot.png', 'rb') as f:
        event['Event']['Attribute'][-1]['data'] = b64encode(f.read()).decode()
    return event


def get_event_with_filename_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "filename",
            "category": "Payload delivery",
            "value": "test_file_name",
            "timestamp": "1603642920",
            "comment": "Filename test attribute",
            "to_ids": True
        }
    ]
    return event


def get_event_with_github_username_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "github-username",
            "category": "Social network",
            "value": "chrisr3d",
            "timestamp": "1603642920",
            "comment": "Github username test attribute"
        }
    ]
    return event


def get_event_with_hash_attributes(to_ids=True):
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = list(
        _get_hash_attributes(to_ids)
    )
    event['Event']['Attribute'].append(
        {
            "uuid": "4846cade-2492-4e7d-856e-2afcd282455b",
            "type": "telfhash",
            "category": "Payload delivery",
            "timestamp": "1603642920",
            "value": "b1217492227645186ff295285cbc827216226b2323597f71ff36c8cc453b0e5f539d0b",
            "comment": "TELFHASH test attribute",
            "to_ids": True
        }
    )
    return event


def get_event_with_hash_composite_attributes(to_ids=True):
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = list(
        _get_hash_composite_attributes(to_ids)
    )
    return event


def get_event_with_hostname_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "hostname",
            "category": "Network activity",
            "value": "circl.lu",
            "timestamp": "1603642920",
            "comment": "Hostname test attribute",
            "to_ids": True
        }
    ]
    return event


def get_event_with_hostname_port_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "hostname|port",
            "category": "Network activity",
            "value": "circl.lu|8443",
            "timestamp": "1603642920",
            "comment": "Hostname|port test attribute",
            "to_ids": True
        }
    ]
    return event


def get_event_with_http_attributes():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_HTTP_METHOD_ATTRIBUTE),
        deepcopy(_USER_AGENT_ATTRIBUTE)
    ]
    return event


def get_event_with_ip_attributes():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "ip-src",
            "category": "Network activity",
            "value": "1.2.3.4",
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "Source IP test attribute"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "ip-dst",
            "category": "Network activity",
            "value": "5.6.7.8",
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "Destination IP test attribute"
        }
    ]
    return event


def get_event_with_ip_port_attributes():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "ip-src|port",
            "category": "Network activity",
            "value": "1.2.3.4|1234",
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "Source IP | Port test attribute"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "ip-dst|port",
            "category": "Network activity",
            "value": "5.6.7.8|5678",
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "Destination IP | Port test attribute"
        }
    ]
    return event


def get_event_with_port_and_as_attributes():
    # The fixtures of these attributes share one uuid: each gets its own here
    event = get_event_with_ip_port_attributes()
    for fixture, uuid in ((get_event_with_as_attribute,
                           '9737c547-e5ac-4b8c-bd3f-6c87fada5bd4'),
                          (get_event_with_hostname_port_attribute,
                           '37010b6c-6475-4dea-885d-4bd50112ffe4')):
        attribute, = fixture()['Event']['Attribute']
        attribute['uuid'] = uuid
        event['Event']['Attribute'].append(attribute)
    return event


def get_event_with_mac_address_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "mac-address",
            "category": "Payload delivery",
            "value": "12:34:56:78:90:AB",
            "timestamp": "1603642920"
        }
    ]
    return event


def get_event_with_malware_sample_attribute():
    event = deepcopy(_BASE_EVENT)
    with open(_TESTFILES_PATH / 'malware_sample.zip', 'rb') as f:
        event['Event']['Attribute'] = [
            {
                "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
                "type": "malware-sample",
                "category": "Payload delivery",
                "value": "oui|8764605c6f388c89096b534d33565802",
                "data": b64encode(f.read()).decode(),
                "to_ids": True,
                "timestamp": "1603642920",
                "comment": "Malware Sample test attribute"
            }
        ]
    return event


def get_event_with_malware_sample_attribute_with_invalid_md5():
    # A malware sample with no valid MD5 to split goes out as the custom
    # attribute, with its payload, its first and last seen times, and its
    # `to_ids` false
    event = get_event_with_malware_sample_attribute()
    event['Event']['Attribute'][0].update(
        {
            'value': 'oui|not an md5', 'to_ids': False,
            'first_seen': '2020-10-25T16:22:00Z',
            'last_seen': '2020-10-26T16:22:00.123456Z'
        }
    )
    return event


def get_event_with_mutex_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "mutex",
            "category": "Artifacts dropped",
            "value": "MutexTest",
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "Mutex test attribute"
        }
    ]
    return event


def get_event_with_named_pipe_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "named pipe",
            "category": "Artifacts dropped",
            "value": "\\.\pipe\testpipe"
        }
    ]
    return event


def get_event_with_pattern_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "pattern-in-file",
            "category": "Artifacts dropped",
            "value": "P4tt3rn_1n_f1l3_t3st",
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "Named pipe test attribute"
        }
    ]
    return event


def get_event_with_patterning_language_attributes():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "sigma",
            "category": "Artifacts dropped",
            "value": "title: Ps.exe Renamed SysInternals Tool description: Detects renamed SysInternals tool execution with a binary named ps.exe as used by Dragonfly APT group and documentied in TA17-293A report reference: https://www.us-cert.gov/ncas/alerts/TA17-293A author: Florian Roth date: 2017/10/22 logsource: product: windows service: sysmon detection: selection: EventID: 1 CommandLine: 'ps.exe -accepteula' condition: selection falsepositives: - Renamed SysInternals tool level: high",
            "timestamp": "1603642920",
            "comment": "Sigma test attribute"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "snort",
            "category": "Network activity",
            "value": "alert http any 443 -> 8.8.8.8 any",
            "timestamp": "1603642920",
            "comment": "Snort test attribute"
        },
        {
            "uuid": "6b6ad9e2-7e0d-4d8a-9f2a-94a3e6d2f7a1",
            "type": "suricata",
            "category": "Network activity",
            "value": 'alert dns any any -> any any (msg:"DNS Query for malicious domain"; dns_query; content:"evil.example.com"; sid:1000001; rev:1;)',
            "timestamp": "1603642920",
            "comment": "Suricata test attribute"
        },
        {
            "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
            "type": "yara",
            "category": "Payload installation",
            "value": 'rule torcryptomining { meta: description = "Tor miner - broken UPX magic string" strings: $upx_erase = {(00 FF 99 41|DF DD 30 33)} condition: $upx_erase at 236 }',
            "timestamp": "1603642920",
            "comment": "Yara test attribute"
        }
    ]
    return event


def get_event_with_port_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_PORT_ATTRIBUTE)
    ]
    return event


def get_event_with_regkey_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "regkey",
            "category": "Persistence mechanism",
            "value": "HKLM\Software\mthjk",
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "Regkey test attribute"
        }
    ]
    return event


def get_event_with_regkey_value_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "regkey|value",
            "category": "Persistence mechanism",
            "value": "HKLM\Software\mthjk|%DATA%\\1234567890",
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "Regkey | value test attribute"
        }
    ]
    return event


def get_event_with_regkey_value_attribute_no_separator():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "regkey|value",
            "category": "Persistence mechanism",
            "value": "HKLM\Software\My_App",
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "Regkey | value test attribute without a `|` separator"
        }
    ]
    return event


def get_event_with_sightings():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = deepcopy(_TEST_SIGHTINGS)
    return event


def get_event_with_sightings_and_references_on_custom_records():
    # A custom attribute, sighted and reported as a false positive, and a
    # custom object referring to it
    event = get_event_with_custom_objects()
    btc, *_ = get_event_with_stix2_custom_attributes()['Event']['Attribute']
    btc['Sighting'] = get_event_with_sightings()['Event']['Attribute'][0]['Sighting']
    event['Event']['Attribute'] = [btc]
    bank_account = event['Event']['Object'][0]
    bank_account['ObjectReference'] = [
        {
            'uuid': 'c3f8b3a2-6c43-4a8e-9a43-2b8e1f0b3c71',
            'object_uuid': bank_account['uuid'],
            'referenced_uuid': btc['uuid'],
            'relationship_type': 'related-to'
        }
    ]
    return event


def get_event_with_size_in_bytes_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_SIZE_IN_BYTES_ATTRIBUTE)
    ]
    return event


def get_event_with_target_attributes():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "target-email",
            "value": "target@email.test",
            "category": "Targeting data"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "target-external",
            "value": "external.target",
            "category": "Targeting data"
        },
        {
            "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
            "type": "target-location",
            "value": "Luxembourg",
            "category": "Targeting data"
        },
        {
            "uuid": "94a2b00f-bec3-4f8a-bea4-e4ccf0de776f",
            "type": "target-machine",
            "value": "target.machine",
            "comment": "Target machine test attribute"
        },
        {
            "uuid": "f2259650-bc33-4b64-a3a8-a324aa7ea6bb",
            "type": "target-org",
            "value": "Blizzard",
            "category": "Targeting data"
        },
        {
            "uuid": "90bd7dae-b78c-4025-9073-568950c780fb",
            "type": "target-user",
            "value": "iglocska",
            "category": "Targeting data"
        }
    ]
    return event


def get_event_with_test_mechanism_attributes():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "snort",
            "category": "Network activity",
            "value": 'alert tcp any any -> any any (msg:"oui")',
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "Snort test attribute"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "yara",
            "category": "Payload installation",
            "value": 'import "pe" rule single_section{condition:pe.number_of_sections == 1}',
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "Yara test attribute"
        }
    ]
    return event


def get_event_with_undefined_attributes():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "comment",
            "category": "Other",
            "value": "Test comment from a STIX header",
            "comment": "Imported from STIX header description"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "comment",
            "category": "Other",
            "value": "Test comment for the journal entry"
        }
    ]
    return event


def get_event_with_url_attributes():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "link",
            "category": "External analysis",
            "value": "https://misp-project.org/download/",
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "Link test attribute"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "uri",
            "category": "Network activity",
            "value": "https://vm.misp-project.org/latest/MISP_v2.4.155@ca03678.ova",
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "URI test attribute"
        },
        {
            "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
            "type": "url",
            "category": "Network activity",
            "value": "https://vm.misp-project.org/latest/",
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "URL test attribute"
        }
    ]
    return event


def get_event_with_vulnerability_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        deepcopy(_NON_INDICATOR_ATTRIBUTE)
    ]
    return event


def get_event_with_weakness_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "weakness",
            "category": "External analysis",
            "value": "CWE-25",
            "timestamp": "1603642920",
            "comment": "Weakness test attribute"
        }
    ]
    return event


def get_event_with_whois_registrar_attribute():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "whois-registrar",
            "category": "Attribution",
            "value": "Registrar.eu"
        }
    ]
    return event


def get_event_with_whois_registrant_attributes():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "whois-registrant-email",
            "category": "Attribution",
            "value": "registrant@email.org"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "whois-registrant-name",
            "category": "Attribution",
            "value": "Registrant Name"
        },
        {
            "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
            "type": "whois-registrant-org",
            "category": "Attribution",
            "value": "Registrant Org"
        },
        {
            "uuid": "94a2b00f-bec3-4f8a-bea4-e4ccf0de776f",
            "type": "whois-registrant-phone",
            "category": "Attribution",
            "value": "0123456789"
        }
    ]
    return event


def get_event_with_windows_service_attributes():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "windows-service-displayname",
            "category": "Artifacts dropped",
            "value": "Report for bugs"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "windows-service-name",
            "category": "Artifacts dropped",
            "value": "BUGREPORT"
        }
    ]
    return event


def get_event_with_x509_fingerprint_attributes():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
            "type": "x509-fingerprint-md5",
            "category": "Payload delivery",
            "value": "8764605c6f388c89096b534d33565802",
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "X509 MD5 fingerprint test attribute"
        },
        {
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
            "type": "x509-fingerprint-sha1",
            "category": "Payload delivery",
            "value": "46aba99aa7158e4609aaa72b50990842fd22ae86",
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "X509 SHA1 fingerprint test attribute"
        },
        {
            "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
            "type": "x509-fingerprint-sha256",
            "category": "Payload delivery",
            "value": "ec5aedf5ecc6bdadd4120932170d1b10f6cfa175cfda22951dfd882928ab279b",
            "to_ids": True,
            "timestamp": "1603642920",
            "comment": "X509 SHA256 fingerprint test attribute"
        }
    ]
    return event


################################################################################
#                              MISP OBJECTS TESTS                              #
################################################################################

def get_embedded_indicator_object_galaxy():
    event = deepcopy(_BASE_EVENT)
    misp_object = dict(_populate_object(_TEST_ASN_OBJECT))
    misp_object['Attribute'][0]['Galaxy'] = [deepcopy(_TEST_MALWARE_GALAXY)]
    misp_object['Attribute'][1]['Galaxy'] = [
        deepcopy(_TEST_COURSE_OF_ACTION_GALAXY)
    ]
    misp_object['Attribute'][2]['Galaxy'] = [deepcopy(_TEST_TEA_MATRIX_GALAXY)]
    event['Event']['Object'] = [misp_object]
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_TOOL_GALAXY),
        deepcopy(_TEST_COURSE_OF_ACTION_GALAXY),
        deepcopy(_TEST_TEA_MATRIX_GALAXY)
    ]
    return event


def get_embedded_non_indicator_object_galaxy():
    event = deepcopy(_BASE_EVENT)
    coa_object = dict(_populate_object(_TEST_COURSE_OF_ACTION_OBJECT))
    coa_object['Attribute'][0]['Galaxy'] = [
        deepcopy(_TEST_ATTACK_PATTERN_GALAXY)
    ]
    coa_object['Attribute'][1]['Galaxy'] = [
        deepcopy(_TEST_COURSE_OF_ACTION_GALAXY)
    ]
    ttp_object = dict(_populate_object(_TEST_VULNERABILITY_OBJECT))
    ttp_object['Attribute'][0]['Galaxy'] = [deepcopy(_TEST_MALWARE_GALAXY)]
    ttp_object['Attribute'][1]['Galaxy'] = [
        deepcopy(_TEST_COURSE_OF_ACTION_GALAXY)
    ]
    event['Event']['Object'] = [
        coa_object,
        ttp_object
    ]
    event['Event']['Galaxy'] = [
        deepcopy(_TEST_COURSE_OF_ACTION_GALAXY),
        deepcopy(_TEST_TOOL_GALAXY)
    ]
    return event


def get_embedded_object_galaxy_with_multiple_clusters():
    event = deepcopy(_BASE_EVENT)
    misp_object = dict(_populate_object(_TEST_ASN_OBJECT))
    misp_object['Attribute'][0]['Galaxy'] = [deepcopy(_TEST_MALWARE_GALAXY)]
    misp_object['Attribute'][1]['Galaxy'] = [
        {
            "uuid": "d752161c-78f6-11e7-a0ea-bfa79b407ce4",
            "name": "Malware",
            "type": "mitre-malware",
            "description": "Name of ATT&CK software",
            "GalaxyCluster": [
                {
                    "uuid": "8787e86d-8475-4f13-acea-d33eb83b6105",
                    "type": "mitre-malware",
                    "value": "Winnti for Linux - S0430",
                    "description": "Winnti for Linux is a trojan designed specifically for targeting Linux systems.",
                    "meta": {
                        "synonyms": [
                            "Winnti for Linux"
                        ]
                    }
                }
            ]
        }
    ]
    event['Event']['Object'] = [misp_object]
    return event


def get_embedded_observable_object_galaxy():
    event = deepcopy(_BASE_EVENT)
    misp_object = dict(_populate_object(_TEST_ASN_OBJECT))
    misp_object['Attribute'][0]['Galaxy'] = [deepcopy(_TEST_MALWARE_GALAXY)]
    event['Event']['Object'] = [misp_object]
    event['Event']['Galaxy'] = [deepcopy(_TEST_TOOL_GALAXY)]
    return event


def get_embedded_threat_actor_object_galaxy():
    event = deepcopy(_BASE_EVENT)
    misp_object = dict(_populate_object(_TEST_DOMAIN_IP_OBJECT))
    attribute = misp_object['Attribute'][0]
    attribute['Galaxy'] = [deepcopy(_TEST_THREAT_ACTOR_GALAXY)]
    attribute['Tag'] = [
        {'name': 'tlp:white'},
        {'name': 'misp-galaxy:threat-actor="Cutting Kitten"'}
    ]
    event['Event']['Object'] = [misp_object]
    return event


def get_event_with_account_objects():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(obj)) for obj in _TEST_ACCOUNT_OBJECTS
    ]
    return event


def get_event_with_account_objects_with_attachment():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(obj)) for obj
        in _TEST_ACCOUNT_WITH_ATTACHMENT_OBJECTS
    ]
    with open(_TESTFILES_PATH / 'octocat.png', 'rb') as f:
        data = b64encode(f.read()).decode()
    for misp_object in event['Event']['Object']:
        misp_object['Attribute'][-1]['data'] = data
    return event


def get_event_with_android_app_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_ANDROID_APP_OBJECT))
    ]
    return event


def get_event_with_artifact_payload_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_ARTIFACT_PAYLOAD_OBJECT))
    ]
    return event


def get_event_with_artifact_url_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_ARTIFACT_URL_OBJECT))
    ]
    return event


def get_event_with_annotation_object():
    event = deepcopy(_BASE_EVENT)
    domain_ip = dict(_populate_object(_TEST_DOMAIN_IP_OBJECT))
    annotation = dict(_populate_object(_TEST_ANNOTATION_OBJECT))
    annotation['ObjectReference'] = [
        {
            "uuid": uuid5(_TEST_UUID, domain_ip['uuid']).__str__(),
            "object_uuid": annotation['uuid'],
            "referenced_uuid": domain_ip['uuid'],
            "relationship_type": "annotates"
        }
    ]

    with open(_TESTFILES_PATH / 'annotation.attachment', 'rb') as f:
        annotation['Attribute'][-1]['data'] = b64encode(f.read()).decode()
    event['Event']['Object'] = [annotation, domain_ip]
    return event


def get_event_with_annotation_object_without_text():
    event = deepcopy(_BASE_EVENT)
    domain_ip = dict(_populate_object(_TEST_DOMAIN_IP_OBJECT))
    annotation = dict(_populate_object(_TEST_ANNOTATION_OBJECT))
    annotation['Attribute'] = [
        attribute for attribute in annotation['Attribute']
        if attribute['object_relation'] != 'text'
    ]
    annotation['ObjectReference'] = [
        {
            "uuid": uuid5(_TEST_UUID, domain_ip['uuid']).__str__(),
            "object_uuid": annotation['uuid'],
            "referenced_uuid": domain_ip['uuid'],
            "relationship_type": "annotates"
        }
    ]
    event['Event']['Object'] = [annotation, domain_ip]
    return event


def get_event_with_asn_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_ASN_OBJECT))
    ]
    return event


def get_event_with_attack_pattern_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_ATTACK_PATTERN_OBJECT))
    ]
    return event


def get_event_with_course_of_action_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_COURSE_OF_ACTION_OBJECT))
    ]
    return event


def get_event_with_cpe_asset_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_CPE_ASSET_OBJECT))
    ]
    return event


def get_event_with_credential_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_CREDENTIAL_OBJECT))
    ]
    return event


def get_event_with_object_with_invalid_name(name):
    event = deepcopy(_BASE_EVENT)
    misp_object = dict(_populate_object(_TEST_BANK_ACCOUNT_OBJECT))
    misp_object['name'] = name
    event['Event']['Object'] = [misp_object]
    return event


def get_event_with_custom_objects():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_BANK_ACCOUNT_OBJECT)),
        dict(_populate_object(_TEST_BTC_WALLET_OBJECT)),
        dict(_populate_object(_TEST_REPORT_OBJECT))
    ]
    return event


def get_event_with_custom_objects_with_first_and_last_seen():
    # On an object no STIX object maps, and on some of its attributes
    event = get_event_with_custom_objects()
    bank_account, btc_wallet, _ = event['Event']['Object']
    bank_account.update(
        {
            'first_seen': '2020-10-25T16:22:00Z',
            'last_seen': '2020-10-26T16:22:00.123456Z'
        }
    )
    bank_account['Attribute'][0]['first_seen'] = '2020-10-25T16:22:00Z'
    btc_wallet['Attribute'][1]['last_seen'] = '2020-10-26T16:22:00Z'
    return event


def get_event_with_directory_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_DIRECTORY_OBJECT))
    ]
    return event


def get_event_with_domain_ip_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_DOMAIN_IP_OBJECT))
    ]
    return event


def get_event_with_domain_ip_object_custom():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_DOMAIN_IP_OBJECT_CUSTOM))
    ]
    return event


def get_event_with_domain_ip_object_standard():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_DOMAIN_IP_OBJECT_STANDARD))
    ]
    return event


def get_event_with_email_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_EMAIL_OBJECT))
    ]
    return event


def get_event_with_email_with_display_names_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_EMAIL_OBJECT_WITH_DISPLAY_NAMES))
    ]
    return event


def get_event_with_employee_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_EMPLOYEE_OBJECT))
    ]
    return event


def get_event_with_file_object_with_artifact():
    event = deepcopy(_BASE_EVENT)
    file_object = dict(_populate_object(_TEST_FILE_OBJECT))
    with open(_TESTFILES_PATH / 'malware_sample.zip', 'rb') as f:
        file_object['Attribute'][0]['data'] = b64encode(f.read()).decode()
    file_object['Attribute'][6]['data'] = "Tm9uLW1hbGljaW91cyBmaWxlCg=="
    event['Event']['Object'] = [file_object]
    return event


def get_event_with_file_object_with_attachment_only():
    event = deepcopy(_BASE_EVENT)
    file_object = dict(
        _populate_object(_TEST_FILE_OBJECT_WITH_ATTACHMENT_ONLY)
    )
    file_object['Attribute'][2]['data'] = "Tm9uLW1hbGljaW91cyBmaWxlCg=="
    event['Event']['Object'] = [file_object]
    return event


def get_event_with_file_and_pe_objects():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_FILE_FOR_PE_OBJECT)),
        dict(_populate_object(_TEST_PE_OBJECT)),
        dict(_populate_object(_TEST_PE_SECTION_OBJECT))
    ]
    return event


def get_event_with_file_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_FILE_OBJECT))
    ]
    return event


def get_event_with_file_object_referencing_an_attribute():
    file_uuid = '4b2a0e1c-7d3f-4e5a-9b6c-8d7e6f5a4b3c'
    ip_uuid = '6c5d4e3f-2a1b-4c0d-8e9f-a0b1c2d3e4f5'
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [
        {
            "uuid": ip_uuid,
            "type": "ip-src",
            "category": "Network activity",
            "value": "1.2.3.4",
            "to_ids": False,
            "timestamp": "1603642920"
        }
    ]
    event['Event']['Object'] = [
        {
            "name": "file",
            "meta-category": "file",
            "description": "File object describing a file",
            "uuid": file_uuid,
            "timestamp": "1603642920",
            "Attribute": [
                {
                    "uuid": "7d6e5f4a-3b2c-4d1e-9f0a-b1c2d3e4f5a6",
                    "type": "filename",
                    "category": "Payload delivery",
                    "object_relation": "filename",
                    "value": "oui",
                    "to_ids": False,
                    "timestamp": "1603642920"
                },
                {
                    "uuid": "8e7f6a5b-4c3d-4e2f-8a1b-c2d3e4f5a6b7",
                    "type": "md5",
                    "category": "Payload delivery",
                    "object_relation": "md5",
                    "value": "b2a5abfeef9e36964281a31e17b57c97",
                    "to_ids": False,
                    "timestamp": "1603642920"
                }
            ],
            "ObjectReference": [
                {
                    "uuid": "9f8a7b6c-5d4e-4f3a-9b2c-d3e4f5a6b7c8",
                    "object_uuid": file_uuid,
                    "referenced_uuid": ip_uuid,
                    "relationship_type": "downloaded-from"
                }
            ]
        }
    ]
    return event


def get_event_with_geolocation_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_GEOLOCATION_OBJECT))
    ]
    return event


def get_event_with_http_request_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_HTTP_REQUEST_OBJECT))
    ]
    return event


def get_event_with_identity_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_IDENTITY_OBJECT))
    ]
    return event


def get_event_with_image_object():
    event = deepcopy(_BASE_EVENT)
    image_object = dict(_populate_object(_TEST_IMAGE_OBJECT))
    with open(_TESTFILES_PATH / 'STIX_logo.png', 'rb') as f:
        image_object['Attribute'][0]['data'] = b64encode(f.read()).decode()
    event['Event']['Object'] = [image_object]
    return event


def get_event_with_intrusion_set_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_INTRUSION_SET_OBJECT))
    ]
    return event


def get_event_with_ip_port_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_IP_PORT_OBJECT))
    ]
    return event


def get_event_with_legal_entity_object():
    event = deepcopy(_BASE_EVENT)
    legal_entity = dict(_populate_object(_TEST_LEGAL_ENTITY_OBJECT))
    with open(_TESTFILES_PATH / 'umbrella_logo.png', 'rb') as f:
        legal_entity['Attribute'][-1]['data'] = b64encode(f.read()).decode()
    event['Event']['Object'] = [legal_entity]
    return event


def get_event_with_lnk_object():
    event = deepcopy(_BASE_EVENT)
    lnk_object = dict(_populate_object(_TEST_LNK_OBJECT))
    with open(_TESTFILES_PATH / 'malware_sample.zip', 'rb') as f:
        lnk_object['Attribute'][5]['data'] = b64encode(f.read()).decode()
    event['Event']['Object'] = [lnk_object]
    return event


def get_event_with_malware_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_MALWARE_OBJECT))
    ]
    return event


def get_event_with_malware_analysis_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_MALWARE_ANALYSIS_OBJECT))
    ]
    return event


def get_event_with_mutex_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_MUTEX_OBJECT))
    ]
    return event


def get_event_with_netflow_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_NETFLOW_OBJECT))
    ]
    return event


def get_event_with_network_connection_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_NETWORK_CONNECTION_OBJECT))
    ]
    return event


def get_event_with_network_socket_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_NETWORK_SOCKET_OBJECT))
    ]
    return event


def get_event_with_news_agency_object():
    event = deepcopy(_BASE_EVENT)
    news_agency = dict(_populate_object(_TEST_NEWS_AGENCY_OBJECT))
    with open(_TESTFILES_PATH / 'AFP_logo.png', 'rb') as f:
        news_agency['Attribute'][-1]['data'] = b64encode(f.read()).decode()
    event['Event']['Object'] = [news_agency]
    return event


def get_event_with_object_references():
    ap_object = dict(_populate_object(_TEST_ATTACK_PATTERN_OBJECT))
    as_object = dict(_populate_object(_TEST_ASN_OBJECT))
    btc_object = dict(_populate_object(_TEST_BTC_WALLET_OBJECT))
    coa_object = dict(_populate_object(_TEST_COURSE_OF_ACTION_OBJECT))
    ip_object = dict(_populate_object(_TEST_IP_PORT_OBJECT))
    person_object = dict(_populate_object(_TEST_PERSON_OBJECT))
    vuln_object = {
        "name": "vulnerability",
        "meta-category": "vulnerability",
        "description": "Vulnerability object describing a common vulnerability",
        "uuid": "651a981f-6f59-4609-b735-e57efb9d44df",
        "timestamp": "1603642920",
        "Attribute": [
            {
                "type": "vulnerability",
                "object_relation": "id",
                "value": "CVE-2021-29921"
            },
            {
                "type": "text",
                "object_relation": "summary",
                "value": "In Python before 3.9.5, the ipaddress library mishandles leading zero characters in the octets of an IP address string."
            }
        ],
        "ObjectReference": [
            {
                "uuid": uuid5(_TEST_UUID, f"{ip_object['uuid']} - affects").__str__(),
                "object_uuid": "651a981f-6f59-4609-b735-e57efb9d44df",
                "referenced_uuid": ip_object['uuid'],
                "relationship_type": "affects"
            }
        ]
    }
    ap_object['ObjectReference'] = [
        {
            "uuid": uuid5(_TEST_UUID, f"{ip_object['uuid']} - threatens").__str__(),
            "object_uuid": ap_object['uuid'],
            "referenced_uuid": ip_object['uuid'],
            "relationship_type": "threatens"
        }
    ]
    as_object['ObjectReference'] = [
        {
            "uuid": uuid5(_TEST_UUID, f"{ip_object['uuid']} - includes").__str__(),
            "object_uuid": as_object['uuid'],
            "referenced_uuid": ip_object['uuid'],
            "relationship_type": "includes"
        }
    ]
    btc_object['ObjectReference'] = [
        {
            "uuid": uuid5(_TEST_UUID, f"{ip_object['uuid']} - connected-to").__str__(),
            "object_uuid": btc_object['uuid'],
            "referenced_uuid": ip_object['uuid'],
            "relationship_type": "connected-to"
        }
    ]
    coa_object['ObjectReference'] = [
        {
            "uuid": uuid5(_TEST_UUID, f"{vuln_object['uuid']} - protects-against").__str__(),
            "object_uuid": coa_object['uuid'],
            "referenced_uuid": vuln_object['uuid'],
            "relationship_type": "protects-against"
        }
    ]
    person_object['ObjectReference'] = [
        {
            "uuid": uuid5(_TEST_UUID, f"{ip_object['uuid']} - owns").__str__(),
            "object_uuid": person_object['uuid'],
            "referenced_uuid": ip_object['uuid'],
            "relationship_type": "owns"
        }
    ]
    ip_object['Attribute'][0]['to_ids'] = True
    ip_object['ObjectReference'] = [
        {
            "uuid": uuid5(_TEST_UUID, coa_object['uuid']).__str__(),
            "object_uuid": ip_object['uuid'],
            "referenced_uuid": coa_object['uuid'],
            "relationship_type": "protected-with"
        }
    ]
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        ap_object, as_object, btc_object, coa_object, ip_object,
        person_object, dict(_populate_object(vuln_object))
    ]
    return event


def get_event_with_object_references_in_relationship_slots():
    ap_object = dict(_populate_object(_TEST_ATTACK_PATTERN_OBJECT))
    btc_object = dict(_populate_object(_TEST_BTC_WALLET_OBJECT))
    coa_object = dict(_populate_object(_TEST_COURSE_OF_ACTION_OBJECT))
    ip_object = dict(_populate_object(_TEST_IP_PORT_OBJECT))
    vuln_object = dict(_populate_object(_TEST_VULNERABILITY_OBJECT))
    weakness_object = dict(_populate_object(_TEST_WEAKNESS_OBJECT))
    other_coa_object = dict(
        _populate_object(
            {
                "name": "course-of-action",
                "meta-category": "misc",
                "description": "An object describing a specific measure taken to prevent or respond to an attack.",
                "uuid": "3c1e8f0a-5b2d-4e7f-9a6c-1d4b7e0f3a2c",
                "timestamp": "1603642920",
                "Attribute": [
                    {
                        "type": "text",
                        "object_relation": "name",
                        "value": "Patch the ipaddress library"
                    },
                    {
                        "type": "text",
                        "object_relation": "type",
                        "value": "Patching"
                    }
                ]
            }
        )
    )

    def references(source, *targets):
        source['ObjectReference'] = [
            {
                "uuid": uuid5(_TEST_UUID, f"{source['uuid']} - {target['uuid']}").__str__(),
                "object_uuid": source['uuid'],
                "referenced_uuid": target['uuid'],
                "relationship_type": relationship
            }
            for target, relationship in targets
        ]

    # Uuids of their own: the attribute fixtures share theirs with others
    vuln_attribute = {
        **get_event_with_vulnerability_attribute()['Event']['Attribute'][0],
        "uuid": "fc3532d3-2e24-4737-a6c6-275fe2fd0068"
    }
    weakness_attribute = {
        **get_event_with_weakness_attribute()['Event']['Attribute'][0],
        "uuid": "986dcb2f-266a-4da0-bd35-d33532685d75"
    }

    btc_object['Attribute'][0]['to_ids'] = True
    ip_object['Attribute'][0]['to_ids'] = True
    references(ap_object, (vuln_attribute, 'exploits'))
    references(
        btc_object, (coa_object, 'protected-with'), (ap_object, 'indicates'),
        (vuln_object, 'exploits')
    )
    references(
        ip_object, (other_coa_object, 'protected-with'),
        (weakness_object, 'exploits'), (weakness_attribute, 'exploits')
    )
    references(vuln_object, (coa_object, 'mitigated-by'))
    references(weakness_object, (other_coa_object, 'mitigated-by'))
    references(coa_object, (other_coa_object, 'complemented-by'))
    event = deepcopy(_BASE_EVENT)
    event['Event']['Attribute'] = [vuln_attribute, weakness_attribute]
    # Every source before its target, but the attack pattern's
    event['Event']['Object'] = [
        btc_object, ip_object, vuln_object, weakness_object, coa_object,
        other_coa_object, ap_object
    ]
    return event


def get_event_with_organization_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_ORGANIZATION_OBJECT))
    ]
    return event


def get_event_with_patterning_language_objects():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(obj)) for obj in _TEST_PATTERNING_LANGUAGE_OBJECTS
    ]
    return event


def get_event_with_non_conforming_object_relations():
    event = deepcopy(_BASE_EVENT)
    patterning_objects = {
        misp_object['name']: dict(_populate_object(misp_object))
        for misp_object in _TEST_PATTERNING_LANGUAGE_OBJECTS
        if misp_object['name'] in ('sigma', 'suricata')
    }
    sigma_object = patterning_objects['sigma']
    suricata_object = patterning_objects['suricata']
    url_object = dict(_populate_object(_TEST_URL_OBJECT))
    for dashed_uuid, odd_uuid, misp_object in zip(
            (
                "f6cd315f-9aa8-44f6-b78e-3f0ff4d10d4d",
                "1ea25060-1a92-4be1-b9a4-d7fbb46e6b52",
                "8fa4e521-4b8b-4f7e-a6ff-1b17c817a5a0"
            ),
            (
                "3b6e0c2a-7d41-4f0b-9c1e-5a8d2f6b4e17",
                "c9d1f4e8-2a6b-4c3d-8e5f-7b0a1d2c3e4f",
                "6f2a9b8c-1d4e-4a7b-b3c5-9e8d7f6a5b4c"
            ),
            (sigma_object, suricata_object, url_object)):
        misp_object['Attribute'].extend(
            (
                {
                    "uuid": dashed_uuid,
                    "type": "text",
                    "object_relation": "weird-relation",
                    "value": f"custom value on the {misp_object['name']} object"
                },
                {
                    "uuid": odd_uuid,
                    "type": "text",
                    "object_relation": "Odd.Case/Relation",
                    "value": f"odd value on the {misp_object['name']} object"
                }
            )
        )
    event['Event']['Object'] = [sigma_object, suricata_object, url_object]
    return event


def get_event_with_full_pe_object():
    """A `pe` object carrying every relation its template defines - the four
    hashes the export writes as PE header hashes, the nine the version info
    resource carries, and the ones no cybox field holds, repeated values
    included. Import-only: the export documentation is hand-maintained, and
    the export tests unpack `_TEST_PE_OBJECT` positionally."""
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_FULL_PE_OBJECT))
    ]
    return event


def get_event_with_pe_object_without_pe_headers():
    """The same `pe` object without either relation the export writes a PE
    header for: the header hashes it carries have nowhere to be written unless
    the export creates the header where it writes them."""
    event = get_event_with_full_pe_object()
    pe_object = event['Event']['Object'][0]
    pe_object['Attribute'] = [
        attribute for attribute in pe_object['Attribute']
        if attribute['object_relation'] not in (
            'entrypoint-address', 'number-sections'
        )
    ]
    return event


def get_event_with_pe_object_with_one_header_hash():
    """The same `pe` object reduced to a single header hash: the export
    builds a PE header for neither of the two relations it is built for, so
    the hash has no header at all to be written on."""
    event = get_event_with_pe_object_without_pe_headers()
    pe_object = event['Event']['Object'][0]
    pe_object['Attribute'] = [
        attribute for attribute in pe_object['Attribute']
        if attribute['object_relation'] == 'authentihash'
    ]
    return event


def get_event_with_pe_objects():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_PE_OBJECT)),
        dict(_populate_object(_TEST_PE_SECTION_OBJECT))
    ]
    return event


def get_event_with_person_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_PERSON_OBJECT))
    ]
    return event


def get_event_with_process_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_PROCESS_OBJECT))
    ]
    return event


def get_event_with_process_object_v2():
    event = deepcopy(_BASE_EVENT)
    process_object = dict(_populate_object(_TEST_PROCESS_OBJECT))
    process_object['Attribute'].extend(
        [
            {
                "uuid": "d85eeb1a-f4a2-4b9f-a367-d84f9a7e6303",
                "type": "text",
                "object_relation": "parent-command-line",
                "value": "grep -nrG iglocska /home/viktor/friends.txt"
            },
            {
                "uuid": "0251692e-6bb8-4de5-9e94-4dfa2834b032",
                "type": "text",
                "object_relation": "parent-process-name",
                "value": "Friends_From_H"
            }
        ]
    )
    event['Event']['Object'] = [
        process_object
    ]
    return event


def get_event_with_hashlookup_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_HASHLOOKUP_OBJECT))
    ]
    return event


def get_event_with_registry_key_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_REGISTRY_KEY_OBJECT))
    ]
    return event


def get_event_with_registry_key_value_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_REGISTRY_KEY_VALUE_OBJECT))
    ]
    return event


def get_event_with_registry_key_and_values_objects():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(misp_object))
        for misp_object in deepcopy(_TEST_REGISTRY_KEY_WITH_VALUES_OBJECTS)
    ]
    return event


_TEST_REGISTRY_KEY_VALUE_CUSTOM_ATTRIBUTE = {
    "type": "text",
    "object_relation": "benign",
    "value": "registry key value known to be legitimate"
}


def get_event_with_registry_key_value_object_custom():
    event = deepcopy(_BASE_EVENT)
    misp_object = deepcopy(_TEST_REGISTRY_KEY_VALUE_OBJECT)
    misp_object['Attribute'].append(
        deepcopy(_TEST_REGISTRY_KEY_VALUE_CUSTOM_ATTRIBUTE)
    )
    event['Event']['Object'] = [dict(_populate_object(misp_object))]
    return event


def get_event_with_registry_key_and_values_objects_custom():
    event = deepcopy(_BASE_EVENT)
    misp_objects = deepcopy(_TEST_REGISTRY_KEY_WITH_VALUES_OBJECTS)
    for misp_object in misp_objects[1:]:
        misp_object['Attribute'].append(
            deepcopy(_TEST_REGISTRY_KEY_VALUE_CUSTOM_ATTRIBUTE)
        )
    event['Event']['Object'] = [
        dict(_populate_object(misp_object)) for misp_object in misp_objects
    ]
    return event


def get_event_with_script_objects():
    event = deepcopy(_BASE_EVENT)
    script_to_malware_object = deepcopy(_TEST_SCRIPT_OBJECT)
    script_to_malware_object['uuid'] = 'ce12c406-cf09-457b-875a-41ab75d6dc4d'
    script_to_malware_object['Attribute'].extend(
        [
            {
                "type": "text",
                "object_relation": "comment",
                "value": "A script that infects command line shells"
            },
            {
                "type": "filename",
                "object_relation": "filename",
                "value": "infected.py"
            },
            {
                "type": "text",
                "object_relation": "script",
                "value": "print('You are infected')"
            },
            {
                "type": "attachment",
                "object_relation": "script-as-attachment",
                "value": "infected.py",
                "data": "cHJpbnQoJ1lvdSBhcmUgaW5mZWN0ZWQnKQo="
            },
            {
                "type": "text",
                "object_relation": "state",
                "value": "Malicious"
            }
        ]
    )
    script_to_tool_object = deepcopy(_TEST_SCRIPT_OBJECT)
    script_to_tool_object['uuid'] = '9d14bdd1-5d32-4b4d-bd50-fd3a9d1c1c04'
    script_to_tool_object['Attribute'].extend(
        [
            {
                "type": "text",
                "object_relation": "comment",
                "value": "A peaceful script"
            },
            {
                "type": "filename",
                "object_relation": "filename",
                "value": "hello.py"
            },
            {
                "type": "text",
                "object_relation": "script",
                "value": "print('Hello World')"
            },
            {
                "type": "attachment",
                "object_relation": "script-as-attachment",
                "value": "hello.py",
                "data": "cHJpbnQoJ0hlbGxvIFdvcmxkJykK"
            },
            {
                "type": "text",
                "object_relation": "state",
                "value": "Harmless"
            }
        ]
    )
    event['Event']['Object'] = [
        dict(_populate_object(script_to_malware_object)),
        dict(_populate_object(script_to_tool_object))
    ]
    return event


def get_event_with_stix2_pattern_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_STIX2_PATTERN_OBJECT))
    ]
    return event


def get_event_with_url_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_URL_OBJECT))
    ]
    return event


def get_event_with_user_account_object():
    event = deepcopy(_BASE_EVENT)
    user_account = deepcopy(_TEST_USER_ACCOUNT_OBJECT)
    with open(_TESTFILES_PATH / 'octocat.png', 'rb') as f:
        user_account['Attribute'][-1]['data'] = b64encode(f.read()).decode()
    user_account['Attribute'].extend(
        [
            {
                "type": "text",
                "object_relation": "account-type",
                "value": "unix"
            },
            {
                "type": "datetime",
                "object_relation": "password_last_changed",
                "value": "2020-10-25T16:22:00Z"
            }
        ]
    )
    event['Event']['Object'] = [dict(_populate_object(user_account))]
    return event


def get_event_with_user_account_objects():
    event = deepcopy(_BASE_EVENT)
    unix_user_account = deepcopy(_TEST_USER_ACCOUNT_OBJECT)
    unix_user_account['Attribute'].append(
        {
            "type": "text",
            "object_relation": "account-type",
            "value": "unix"
        }
    )
    windows_user_account = deepcopy(_TEST_USER_ACCOUNT_OBJECT)
    windows_user_account['Attribute'].append(
        {
            "type": "text",
            "object_relation": "account-type",
            "value": "windows-local"
        },
    )
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_USER_ACCOUNT_OBJECT)),
        dict(_populate_object(unix_user_account)),
        dict(_populate_object(windows_user_account))
    ]
    return event


def get_event_with_vulnerability_and_weakness_objects():
    event = deepcopy(_BASE_EVENT)
    weakness = dict(_populate_object(_TEST_WEAKNESS_OBJECT))
    vulnerability = dict(_populate_object(_TEST_VULNERABILITY_OBJECT))
    vulnerability['ObjectReference'] = [
        {
            "uuid": uuid5(_TEST_UUID, weakness['uuid']).__str__(),
            "object_uuid": vulnerability['uuid'],
            "referenced_uuid": weakness['uuid'],
            "relationship_type": "weakened-by"
        }
    ]
    event['Event']['Object'] = [vulnerability, weakness]
    return event


def get_event_with_vulnerability_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_VULNERABILITY_OBJECT))
    ]
    return event


def get_event_with_weakness_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_WEAKNESS_OBJECT))
    ]
    return event


def get_event_with_whois_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_WHOIS_OBJECT))
    ]
    return event


def get_event_with_x509_object():
    event = deepcopy(_BASE_EVENT)
    event['Event']['Object'] = [
        dict(_populate_object(_TEST_X509_OBJECT))
    ]
    return event


def _get_hash_attributes(to_ids):
    for attribute_type, attribute in get_hash_attributes().items():
        misp_attribute = {
            'type': attribute_type,
            'category': 'Payload delivery',
            'timestamp': "1603642920",
            'comment': f'{attribute_type.upper()} test attribute',
            'to_ids': to_ids
        }
        misp_attribute.update(attribute)
        yield misp_attribute


def _get_hash_composite_attributes(to_ids):
    hash_attributes = get_hash_attributes()
    index = 1
    for attribute_type, attribute in hash_attributes.items():
        misp_attribute = {
            'uuid': attribute['uuid'],
            'type': f'filename|{attribute_type}',
            'category': 'Payload delivery',
            'value': f"filename{index}|{attribute['value']}",
            'timestamp': "1603642920",
            'comment': f'Filename|{attribute_type} test attribute',
            'to_ids': to_ids
        }
        index += 1
        yield misp_attribute


def get_hash_attributes():
    return {
        "md5": {
            "value": "b2a5abfeef9e36964281a31e17b57c97",
            "uuid": "34cb1a7c-55ec-412a-8684-ba4a88d83a45",
        },
        "sha1": {
            "value": "2920d5e6c579fce772e5506caf03af65579088bd",
            "uuid": "f2259650-bc33-4b64-a3a8-a324aa7ea6bb",
        },
        "sha224": {
            "value": "5d6dc524ce96b1bb5e96d8dc116ff53b457ffb7f16afd9019a0dd8e9",
            "uuid": "90bd7dae-b78c-4025-9073-568950c780fb",
        },
        "sha256": {
            "value": "7fa3abc229fd3cb9a0a6f07d9da15e35528c630d0ad5902d5422b305cae7eaa4",
            "uuid": "2007ec09-8137-4a71-a3ce-6ef967bebacf",
        },
        "sha384": {
            "value": "ec1f92f1d30b71ffd866fe643a5fde9b64ac86398bfd3f24302bb2bae97e2b281f67666e7167dfdeb60006e2924636ce",
            "uuid": "c8760340-85a9-4e40-bfde-522d66ef1e9f",
        },
        "sha512": {
            "value": "28c9409ebaed767fe240ecacf727f9a5bd9f17fbd054f7dff2770a81878e56b176bf5f0cd196217ac785dd88e807a78ef3ee8b8122aba15c9ffb5c143794e6fe",
            "uuid": "55ffda25-c3fe-48b5-a6eb-59c986cb593e",
        },
        "ssdeep": {
            "value": "96:QRWkwoBevsL0JsIQ3pq8dxbuTet7eU/uEzAfue9atn0JbIi:QRWktBe80JsIIq8dxKyPew0JbIi",
            "uuid": "9060e814-a36f-45ab-84e5-66fc82dc7cff",
        },
        "authentihash": {
            "value": "b3b8b4ac8ac98e610c49b4c5306b95ea2836348492b5c488f584a223541283cc",
            "uuid": "91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f",
        },
        "imphash": {
            "value": "68f013d7437aa653a8a98a05807afeb1",
            "uuid": "518b4bcb-a86b-4783-9457-391d548b605b",
        },
        "pehash": {
            "value": "ffb7a38174aab4744cc4a509e34800aee9be8e57",
            "uuid": "94a2b00f-bec3-4f8a-bea4-e4ccf0de776f",
        },
        "sha512/224": {
            "value": "5d6dc524ce96b1bb5e96d8dc116ff53b457ffb7f16afd9019a0dd8e9",
            "uuid": "bb8c9a01-55ba-4fac-9f2f-cdc31ed774a5",
        },
        "sha512/256": {
            "value": "82333533f7f7cb4123bceee76358b36d4110e03c2219b80dced5a4d63424cc93",
            "uuid": "2d35a390-ccdd-4d6b-a36d-513b05e3682a",
        },
        "tlsh": {
            "value": "c325af62e2f15cf7c32316389d1b57a46827be703d3879866bf52c385f396813829297",
            "uuid": "7467406e-88d3-4856-afc9-412459bc3c8b",
        },
        "vhash": {
            "value": "115056655d15151138z66hz1021z55z66z3",
            "uuid": "cea8c6f6-696c-41cc-b7c7-2566ca0b0975",
        },
        "sha3-224": {
            "value": "47d20efbf11c63c0b683560e61f7eb2eb314b68d9e714f8feeba0cfc",
            "uuid": "f750c3d9-b7c6-4054-9bb4-f9b0b74688c9",
        },
        "sha3-256": {
            "value": "39725234628358bcce613d1d1c07c2c3d2d106e3a6ac192016b46e5dddcd03f4",
            "uuid": "e9f3dab7-1c2d-43ca-8bf7-d49214ca81a6",
        },
        "sha3-384": {
            "value": "93bc97650d11bd9814f6658989605751f3279da1cffe4c7e3fafc99ce5a7bee9884daa8b70a6f0010132ee9585ead568",
            "uuid": "0d40e61c-fafa-4b8c-b5d0-60d768f649a1",
        },
        "sha3-512": {
            "value": "fdd67b8bd14e66e4b4fd9b67cff26e8e8d254569e5977c41a1bf11a33ddd758681d8f0a891be4c6c728509e2cbf20ea272a443b2a494fe52e85a3f45954db748",
            "uuid": "7e5ec865-a97c-41ba-99ba-a21c006da460",
        },
    }

################################################################################
#                              FEED TEST SAMPLES.                              #
################################################################################

def get_attributes_feed():
    return [
        {
            "Attribute": {
                "category": "Network activity",
                "type": "ip-src",
                "to_ids": True,
                "uuid": "7a8932ed-aef2-4e49-84aa-a5499df161ad",
                "timestamp": "1657805146",
                "value": "1.1.1.1"
            },
            "Event": {
                "uuid": "a6ef17d6-91cb-4a05-b10b-2f045daf874c",
                "info": "MISP-STIX-Converter test event",
                "date": "2020-10-25",
                "timestamp": "1603642920",
                "Orgc": {
                    "name": "MISP-Project",
                    "uuid": "a0c22599-9e58-4da4-96ac-7051603fa951"
                }
            },
        },
        {
            "Attribute": {
                "category": "Network activity",
                "type": "ip-src",
                "to_ids": True,
                "uuid": "ed07dc1a-6a47-4eb5-910a-9a18407c4217",
                "timestamp": "1657805146",
                "value": "8.8.8.8"
            },
            "Event": {
                "uuid": "a6ef17d6-91cb-4a05-b10b-2f045daf874c",
                "info": "MISP-STIX-Converter test event",
                "date": "2020-10-25",
                "timestamp": "1603642920",
                "Orgc": {
                    "name": "MISP-Project",
                    "uuid": "a0c22599-9e58-4da4-96ac-7051603fa951"
                }
            },
        },
        {
            "Attribute": {
                "category": "Network activity",
                "type": "ip-src",
                "to_ids": True,
                "uuid": "14c5e9f3-e959-4359-925c-013bbb04d2b3",
                "timestamp": "1657805146",
                "value": "1.2.3.4"
            },
            "Event": {
                "uuid": "a6ef17d6-91cb-4a05-b10b-2f045daf874c",
                "info": "MISP-STIX-Converter test event",
                "date": "2020-10-25",
                "timestamp": "1603642920",
                "Orgc": {
                    "name": "MISP-Project",
                    "uuid": "a0c22599-9e58-4da4-96ac-7051603fa951"
                }
            },
        },
        {
            "Attribute": {
                "category": "Network activity",
                "type": "ip-src",
                "to_ids": True,
                "uuid": "23a320d1-3cfd-46e6-8cdb-0f71088560f5",
                "timestamp": "1657805146",
                "value": "5.6.7.8"
            },
            "Event": {
                "uuid": "a6ef17d6-91cb-4a05-b10b-2f045daf874c",
                "info": "MISP-STIX-Converter test event",
                "date": "2020-10-25",
                "timestamp": "1603642920",
                "Orgc": {
                    "name": "MISP-Project",
                    "uuid": "a0c22599-9e58-4da4-96ac-7051603fa951"
                }
            }
        }
    ]
