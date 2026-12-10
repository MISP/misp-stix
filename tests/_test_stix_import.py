#!/usr/bin/env python
# -*- coding: utf-8 -*-

import importlib
import inspect
import json
import pkgutil
import re
from base64 import b64encode
from collections import defaultdict
from datetime import datetime
from contextlib import ExitStack
from functools import lru_cache
from misp_stix_converter import (
    ExternalSTIX2toMISPParser, InternalSTIX2toMISPParser, MISP_org_uuid,
    stix_2_to_misp)
from misp_stix_converter.misp_stix_mapping import Mapping
from misp_stix_converter.stix2misp import converters
from misp_stix_converter.stix2misp.converters._galaxy_definitions import (
    GALAXY_DEFINITIONS)
from misp_stix_converter.stix2misp.converters.stix2mapping import (
    InternalSTIX2Mapping)
from misp_stix_converter.tools.misp_object_templates import (
    _custom_property_name, _custom_property_relation,
    _extension_property_name, _ORIGINAL_NAMES_PROPERTY,
    _template_custom_properties)
from pathlib import Path
from pymisp import AbstractMISP, MISPAttribute, MISPEvent, MISPGalaxy
from stix2.parsing import dict_to_stix2
from tempfile import TemporaryDirectory
from typing import Optional
from unittest.mock import patch
from uuid import UUID, uuid5
from ._test_stix import (
    MISP_PROJECT_IDENTITY_ID, MISP_PROPERTY_EXTENSION_ID, PLANTED_TEMPLATE,
    TestSTIX, append_further_values, spell_non_pattern_value)
from .test_events import _SHIPPED_GALAXY_UUIDS
from .update_documentation import (
    AttributesDocumentationUpdater, GalaxiesDocumentationUpdater,
    ObjectsDocumentationUpdater)

PATTERNS = ('_ATTRIBUTES', '_OBJECTS')
# The fields of the `misp-*` types the custom property does not name once its
# prefix is left out
_MISP_TYPE_FIELDS = {
    'misp-attribute': {'x_misp_type': 'attribute_type'},
    'misp-galaxy-cluster': {
        'x_misp_name': 'galaxy_name', 'x_misp_type': 'galaxy_type'
    }
}
UUIDv4 = UUID('76beed5f-7251-457e-8c2a-b45f7b589d3d')

# A producer name asking for a second taxonomy entry inside the tag it is
# written into, and what a MISP taxonomy tag value can carry of it.
SMUGGLING_PRODUCER = 'Evil" tlp:clear misp-galaxy:producer="CIRCL'
SANITISED_PRODUCER = 'Evil tlp:clear misp-galaxy:producer=CIRCL'

# The same, in the slots of the other tags a conversion writes: the value a
# galaxy is named by, and the predicate naming the taxonomy it belongs to.
SMUGGLING_TAG_VALUE = 'Evil" tlp:red misp-galaxy:mitre-malware="BISCUIT'
SANITISED_TAG_VALUE = 'Evil tlp:red misp-galaxy:mitre-malware=BISCUIT'
SMUGGLING_TAG_PREDICATE = 'mitre-malware" tlp:red misp-galaxy:threat-actor="APT'
SANITISED_TAG_PREDICATE = 'mitre-malware tlp:red misp-galaxy:threat-actor=APT'

# A slot made of nothing but what a tag cannot carry: sanitising it leaves no
# text at all, so there is no tag left to write.
UNUSABLE_TAG_SLOT = '\x01'

# The two classification Warnings `record_classification` writes: the Internal
# parser chosen from the document content, and a detection result a
# Classification Override overruled - one text per side the operator took.
CLASSIFICATION_FROM_CONTENT_WARNING = (
    'The Internal parser was selected from the document content itself. Use '
    'the `classification` parameter to make this choice explicit.'
)
CLASSIFICATION_OVERRIDDEN_TO_EXTERNAL_WARNING = (
    'The STIX document content is detected as internal, but is parsed as '
    'external as requested with the `classification` parameter.'
)
CLASSIFICATION_OVERRIDDEN_TO_INTERNAL_WARNING = (
    'The STIX document content is detected as external, but is parsed as '
    'internal as requested with the `classification` parameter.'
)

# `dash_meta_fields` is legacy-only since the `x_misp_original_names` channel:
# it restores the `-` of the keys it lists in the bundles exported before the
# channel, and takes no new entry - a key the corpus gains from now on travels
# with its spelling. Pinned here so a change to it is a conscious step rather
# than a corpus bump;
# 22 entries, `x_misp_budapest_convention` among them: a galaxy that maps to
# an SDO in 2.1 carries it, so a 2.0-only reading would take it for dead -
# the legacy bundles this list exists for do carry it.
_FROZEN_DASH_META_FIELDS = (
    'x_misp_attribution_confidence',
    'x_misp_budapest_convention',
    'x_misp_cfr_suspected_state_sponsor',
    'x_misp_cfr_suspected_victims',
    'x_misp_cfr_target_category',
    'x_misp_cfr_type_of_incident',
    'x_misp_colt_average',
    'x_misp_colt_median',
    'x_misp_microsoft_origin_threat',
    'x_misp_mode_of_operation',
    'x_misp_payment_method',
    'x_misp_ransomenotes_files',
    'x_misp_ransomenotes_refs',
    'x_misp_ransomnotes_filenames',
    'x_misp_ransomnotes_files',
    'x_misp_ransomnotes_filesnames',
    'x_misp_ransomnotes_refs',
    'x_misp_spoken_language',
    'x_misp_suspected_victims',
    'x_misp_target_category',
    'x_misp_targeted_sector',
    'x_misp_threat_actor_classification'
)

# The uuid an instance holds a galaxy by when misp-galaxy defines none for its
# type, as its clusters carry it
_CARRIED_GALAXY_UUID = '5f3c1a9e-7b2d-4e8f-9a6c-0d1e2f3a4b5c'


@lru_cache(maxsize=1)
def _shipped_object_templates() -> tuple:
    # The name and the attributes of every template pymisp ships, read straight
    # from the definition files rather than through the template reader under
    # test, in name order.
    templates = []
    for path in sorted(AbstractMISP().misp_objects_path.iterdir()):
        definition = path / 'definition.json'
        if definition.is_file():
            with open(definition, 'rb') as f:
                templates.append((path.name, json.load(f)['attributes']))
    return tuple(templates)


_OBJECT_TABLE_NAME = re.compile(r'^(.+)_(?:object|pattern)_mapping$')


@lru_cache(maxsize=1)
def _internal_object_tables() -> tuple:
    # Every `<object>_object_mapping` and `<object>_pattern_mapping` table an
    # Internal mapping class holds, found by walking the converters package so
    # a class added later is covered without being listed here. Each entry
    # names the class, the table, the `<object>` part and the table itself.
    tables = []
    for module_info in pkgutil.iter_modules(converters.__path__):
        module = importlib.import_module(
            f'{converters.__name__}.{module_info.name}'
        )
        for class_name, cls in inspect.getmembers(module, inspect.isclass):
            if cls.__module__ != module.__name__:
                continue
            if not class_name.startswith('Internal'):
                continue
            if not class_name.endswith('Mapping'):
                continue
            for attribute, table in vars(cls).items():
                if not isinstance(table, Mapping):
                    continue
                table_name = attribute.rsplit('__', 1)[-1]
                match = _OBJECT_TABLE_NAME.match(table_name)
                if match is not None:
                    tables.append((class_name, table_name, match.group(1), table))
    return tuple(tables)


_GALAXY_SUMMARY_MAPPING = {
    'attack-pattern': 'Attack Pattern (mitre-attack-pattern)',
    'course-of-action': 'Course of Action (mitre-course-of-action)',
    'identity': 'Sector (sector)',
    'intrusion-set': 'Intrusion Set (mitre-intrusion-set)',
    'malware': 'Malware (mitre-malware)',
    'threat-actor': 'Threat Actor (threat-actor)',
    'tool': 'Tool (mitre-tool)',
    'vulnerability': 'Branded Vulnerability (branded-vulnerability)',
}

_EXT_GALAXY_SUMMARY_MAPPING = {
    'attack-pattern': 'STIX Attack Pattern (stix-attack-pattern)',
    'campaign': 'STIX Campaign (stix-campaign)',
    'course-of-action': 'STIX Course of Action (stix-course-of-action)',
    'identity': 'Sector (sector)',
    'intrusion-set': 'STIX Intrusion Set (stix-intrusion-set)',
    'location': 'STIX Location (stix-location)',
    'malware': 'STIX Malware (stix-malware)',
    'threat-actor': 'STIX Threat Actor (stix-threat-actor)',
    'tool': 'STIX Tool (stix-tool)',
    'vulnerability': 'STIX Vulnerability (stix-vulnerability)',
}

class TestSTIX2Bundles:
    @staticmethod
    def _get_variable_names(names):
        for name in names:
            if not name.startswith('_'):
                continue
            if any(name.endswith(pattern) for pattern in PATTERNS):
                yield name

    @staticmethod
    def _handle_report_with_description(report, indicator_id):
        report['name'] = 'HTRAN - Persistent threat'
        report['description'] = (
            'HTran is a rudimentary connection bouncer, designed to redirect '
            'TCP traffic destined for one host to an alternate host. '
            'The source code copyright notice indicates that HTran was authored '
            'by "lion", a well-known Chinese hacker and member of "HUC", the '
            'Honker Union of China. The purpose of this type of tool is to '
            'disguise either the true source or destination of Internet '
            'traffic in the course of hacking activity.'
        )
        report['object_refs'] = [indicator_id]
        return report

    @staticmethod
    def _populate_references(*object_ids):
        references = defaultdict(list)
        for object_id in object_ids:
            feature = (
                'object_marking_refs'
                if object_id.startswith('marking-definition--')
                else 'object_refs'
            )
            references[feature].append(object_id)
        return references


class TestSTIX2Import(TestSTIX):
    # Opinion is a STIX 2.1 object type, but one in a 2.0 Bundle reaches the
    # import as a Dict-Form Object, so both versions need the mapping.
    __opinion_mapping = {
        'strongly-disagree': 0,
        'disagree': 25,
        'neutral': 50,
        'agree': 75,
        'strongly-agree': 100
    }

    def opinion_mapping(self, field):
        return self.__opinion_mapping.get(field)

    _UUIDv4 = UUID('76beed5f-7251-457e-8c2a-b45f7b589d3d')

    @staticmethod
    def _reported_messages(reports: dict) -> list:
        """Flatten the errors or warnings of every parsed identifier."""
        return [
            message for identifier_reports in reports.values()
            for message in identifier_reports
        ]

    @staticmethod
    def _custom_value(stix_object, field: str, room: Optional[dict] = None):
        """Read a MISP value of a fixture object, in either syntax.

        A Custom Property Name is read as itself, then under its Extension
        Property Name inside the MISP property extension. The fixture is the
        input, so the name goes through the export's escape, not through the
        strip the import reads it with.

        :param stix_object: the fixture object, or the part of one, carrying
            the value
        :param field: the `x_misp_` name of the value
        :param room: the Nested Room holding the values of a part, which has
            no extension of its own
        :return: the value, or `None` when the object carries none
        """
        if field in stix_object:
            return stix_object[field]
        if room is None:
            room = stix_object.get('extensions', {}).get(
                MISP_PROPERTY_EXTENSION_ID, {}
            )
        return room.get(
            _extension_property_name(_custom_property_relation(field))
        )

    @staticmethod
    def _misp_type_value(stix_object, field: str):
        """Read a field of a fixture's custom MISP object, in either syntax.

        An `x-misp-*` object carries it as the custom property, a `misp-*`
        object under the name without the prefix, apart from the attribute
        type and the galaxy type and name, which other STIX properties name
        already.

        :param stix_object: the fixture's `x-misp-*` or `misp-*` object
        :param field: the `x_misp_` name of the field
        :return: the value, or `None` when the object carries none
        """
        if field in stix_object:
            return stix_object[field]
        names = _MISP_TYPE_FIELDS.get(stix_object['type'], {})
        return stix_object.get(
            names.get(field, _custom_property_relation(field))
        )

    @staticmethod
    def _nested_room(stix_object, *steps) -> dict:
        """Read a Nested Room of a fixture object's MISP property extension.

        :param stix_object: the fixture object carrying the extension
        :param steps: the keys leading to the room inside the extension,
            such as `'values', '1'`
        :return: the room, or an empty one when the object carries none
        """
        room = stix_object.get('extensions', {}).get(
            MISP_PROPERTY_EXTENSION_ID, {}
        )
        for step in steps:
            try:
                room = room[step]
            except KeyError:
                return {}
        return room

    @staticmethod
    def _misp_value_pattern_paths(field: str) -> tuple:
        """Name the object paths a fixture pattern compares a MISP value at.

        The Custom Property Name itself, then its Extension Property Name
        inside the MISP property extension. The fixture is the input, so the
        name goes through the export's escape, as for `_custom_value`.

        :param field: the `x_misp_` name of the value
        :return: the object path in each syntax
        """
        return (
            field,
            f"extensions.'{MISP_PROPERTY_EXTENSION_ID}'."
            f"{_extension_property_name(_custom_property_relation(field))}"
        )

    def _pattern_misp_value(self, pattern: dict, field: str):
        """Read a MISP value of a fixture pattern parsed by path, in either
        syntax."""
        value, = (
            pattern[path] for path in self._misp_value_pattern_paths(field)
            if path in pattern
        )
        return value

    @staticmethod
    def _dict_form_timestamp(timestamp: str):
        """The `datetime` a dict-form object's timestamp string stands for.

        Only typed STIX objects parse their timestamps: the ones left as plain
        dicts keep the string the document carried.
        """
        return datetime.fromisoformat(timestamp.replace('Z', '+00:00'))

    @classmethod
    def _stix_timestamp(cls, timestamp):
        """The `datetime` of a fixture object's timestamp, typed or dict-form."""
        if isinstance(timestamp, str):
            return cls._dict_form_timestamp(timestamp)
        return timestamp

    def _check_dangling_object_ref_error(self, object_ref, errors):
        """A reference to an object the bundle does not carry is named."""
        dangling_errors = self._reports_matching(
            errors, f'Error loading the STIX object with id {object_ref}'
        )
        self.assertEqual(len(dangling_errors), 1)

    def _check_dangling_object_ref_error_absence(self, errors):
        """References the bundle resolves - including the observable objects
        an Observed Data consumed - have nothing to report."""
        self.assertEqual(
            self._reports_matching(errors, 'Error loading the STIX object'), []
        )

    def _check_unreferenced_invalid_object_error(self, object_id, errors):
        """An invalid object nothing references is a loss the end-of-parse
        sweep names - the bundle carried it, distinct from a dangling
        reference to an object it never sent."""
        unreferenced_errors = self._reports_matching(
            errors, f'Unreadable STIX object with id {object_id}'
        )
        self.assertEqual(len(unreferenced_errors), 1)

    def _check_unreferenced_invalid_object_error_absence(self, errors):
        """Invalid objects a reference consumed - recovered and applied, or
        named by the loading error the reference produced - are reported
        exactly once, never again by the end-of-parse sweep."""
        self.assertEqual(
            self._reports_matching(errors, 'Unreadable STIX object'), []
        )

    def _check_dict_form_analyst_note(self, misp_note, stix_note):
        """A Note the STIX version does not know arrives as a plain dict."""
        self.assertIsInstance(stix_note, dict)
        self.assertEqual(misp_note.uuid, stix_note['id'].split('--')[1])
        self.assertEqual(misp_note.note, stix_note['content'])
        self.assertEqual(misp_note.authors, stix_note['authors'][0])
        self.assertEqual(misp_note.language, stix_note['lang'])
        for field in ('created', 'modified'):
            self.assertEqual(
                getattr(misp_note, field),
                self._dict_form_timestamp(stix_note[field])
            )

    def _check_dict_form_analyst_opinion(self, misp_opinion, stix_opinion):
        """An Opinion the STIX version does not know arrives as a plain dict."""
        self.assertIsInstance(stix_opinion, dict)
        self.assertEqual(misp_opinion.uuid, stix_opinion['id'].split('--')[1])
        if 'x_misp_opinion' in stix_opinion:
            self.assertEqual(
                misp_opinion.opinion, stix_opinion['x_misp_opinion']
            )
        else:
            self.assertEqual(
                misp_opinion.opinion,
                self.opinion_mapping(stix_opinion['opinion'])
            )
        self.assertEqual(misp_opinion.comment, stix_opinion['explanation'])
        self.assertEqual(misp_opinion.authors, stix_opinion['authors'][0])
        for field in ('created', 'modified'):
            self.assertEqual(
                getattr(misp_opinion, field),
                self._dict_form_timestamp(stix_opinion[field])
            )

    def _check_dict_form_object(self, misp_object, stix_object, name):
        """A MISP object built from an SDO the STIX version does not know,
        which arrives as a plain dict: its timestamp is the string the
        document carried. Returns the attributes by object relation."""
        self.assertIsInstance(stix_object, dict)
        self.assertEqual(misp_object.name, name)
        self.assertEqual(misp_object.uuid, stix_object['id'].split('--')[1])
        self.assertEqual(
            misp_object.timestamp,
            self._dict_form_timestamp(stix_object['modified'])
        )
        return {
            attribute.object_relation: attribute.value
            for attribute in misp_object.attributes
        }

    def _check_dict_form_geolocation_object(self, misp_object, location):
        attributes = self._check_dict_form_object(
            misp_object, location, 'geolocation'
        )
        self.assertEqual(attributes['city'], location['city'])
        self.assertEqual(attributes['countrycode'], location['country'])
        self.assertEqual(attributes['address'], location['street_address'])
        self.assertEqual(attributes['zipcode'], location['postal_code'])
        self.assertEqual(float(attributes['latitude']), location['latitude'])
        self.assertEqual(float(attributes['longitude']), location['longitude'])
        self.assertEqual(
            float(attributes['accuracy-radius']), location['precision'] / 1000
        )
        return attributes

    def _check_dict_form_malware_analysis_object(
            self, misp_object, malware_analysis):
        attributes = self._check_dict_form_object(
            misp_object, malware_analysis, 'malware-analysis'
        )
        self.assertEqual(attributes['product'], malware_analysis['product'])
        self.assertEqual(attributes['version'], malware_analysis['version'])
        self.assertEqual(attributes['result'], malware_analysis['result'])
        self.assertEqual(attributes['module'], malware_analysis['modules'][0])
        # The datetime values a dict-form object carries are strings too
        for object_relation, field in (
                ('submitted_time', 'submitted'),
                ('start_time', 'analysis_started'),
                ('end_time', 'analysis_ended')):
            self.assertEqual(
                attributes[object_relation],
                self._dict_form_timestamp(malware_analysis[field])
            )
        return attributes

    def _check_duplicate_object_id_warning(self, object_id, warnings):
        """The last occurrence wins, but the shadowing is never silent."""
        duplicate_warnings = self._reports_matching(
            warnings, 'Duplicate STIX object id'
        )
        self.assertEqual(len(duplicate_warnings), 1)
        self.assertIn(object_id, duplicate_warnings[0])

    @staticmethod
    def _invalid_tlp_markings(marking_id: str, *tlp_values) -> list:
        """The Marking Definitions a bundle carries under a single id.

        A TLP marking under an id the specification does not give it fails
        `stix2` validation in both versions, which is what puts the objects
        below on the invalid objects path - the shape a sender minting its
        own TLP markings writes, with one id reused.
        """
        return [
            {
                'type': 'marking-definition', 'id': marking_id,
                'created': '2017-01-20T00:00:00.000Z',
                'definition_type': 'tlp', 'definition': {'tlp': tlp_value}
            } for tlp_value in tlp_values
        ]

    def _check_duplicate_invalid_marking_warning(self, marking_id, warnings):
        """The marking governing the data may not be the one that was sent."""
        duplicate_warnings = self._reports_matching(
            warnings, 'Duplicate invalid Marking Definition id'
        )
        self.assertEqual(len(duplicate_warnings), 1)
        self.assertIn(marking_id, duplicate_warnings[0])

    # A TLP value carrying the one character the taxonomy grammar cannot
    # escape, and the single entry it has to be read as.
    _MARKING_WRITING_A_SECOND_TAG = 'red" misp-galaxy:threat-actor="APT1'
    _MARKING_AS_ONE_TAG = 'tlp:red misp-galaxy:threat-actor=APT1'

    def _check_marking_definition_tag_grammar(self, bundle):
        """A marking definition is read as one taxonomy entry, never two.

        The tag a marking becomes is one this library writes out of the
        marking's own fields, so it goes through the one tag builder:
        the `"` a sender put in the value would otherwise close the slot and
        let the marking decide what else the data it governs is tagged with.
        """
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        attribute = self.parser.misp_event.attributes[0]
        self.assertEqual(
            [tag.name for tag in attribute.tags], [self._MARKING_AS_ONE_TAG]
        )

    def _check_duplicate_invalid_marking_warning_absence(self, warnings):
        """Invalid objects a bundle keeps apart, or does not apply."""
        self.assertEqual(
            self._reports_matching(
                warnings, 'Duplicate invalid Marking Definition id'
            ), []
        )

    def _check_merged_indicator_warning(
            self, record_uuid, object_ids, discarded, warnings):
        """An Indicator merged into an Observed Data names what it took away."""
        merge_warnings = self._reports_matching(warnings, 'Merged MISP record')
        self.assertEqual(len(merge_warnings), 1)
        self.assertIn(record_uuid, merge_warnings[0])
        for object_id in (*object_ids, *discarded):
            self.assertIn(object_id, merge_warnings[0])

    def _check_merged_indicator_warning_absence(self, warnings):
        """An Indicator the Observed Data merging it says again in full."""
        self.assertEqual(
            self._reports_matching(warnings, 'Merged MISP record'), []
        )

    def _check_unknown_custom_property_warning(
            self, name, field, relation, warnings):
        """A custom property no template nor table knows names what it became."""
        reports = self._reports_matching(warnings, 'Unknown custom property')
        self.assertEqual(len(reports), 1, reports)
        for text in (f'"{field}"', f'"{name}"', f'"{relation}"'):
            self.assertIn(text, reports[0])

    def _check_unmapped_hashes(
            self, misp_objects, hashes, object_id, warnings):
        """A hash name no mapping knows keeps its value as a text attribute
        under the name lowercased, reported once for each object holding it."""
        for misp_object, stix_hashes in zip(misp_objects, hashes):
            self.assertIn(
                ('text', 'crc32', stix_hashes['CRC32']),
                [
                    (attribute.type, attribute.object_relation, attribute.value)
                    for attribute in misp_object.attributes
                ]
            )
        reports = self._reports_matching(warnings, 'Unknown hash type')
        self.assertEqual(len(reports), len(misp_objects), reports)
        for report in reports:
            for text in ('"CRC32"', '"crc32"', object_id):
                self.assertIn(text, report)

    def _check_unusable_producer_warning(self, producer, warnings):
        """A producer name a taxonomy tag has nothing left to carry from."""
        producer_warnings = self._reports_matching(
            warnings, 'Unusable producer name'
        )
        self.assertEqual(len(producer_warnings), 1)
        self.assertIn(producer, producer_warnings[0])

    def _check_sanitised_producer_warning(self, producer, sanitised, warnings):
        """A producer name is one taxonomy entry, whatever it carries."""
        producer_warnings = self._reports_matching(
            warnings, 'Sanitised producer name'
        )
        self.assertEqual(len(producer_warnings), 1)
        for value in (producer, sanitised):
            self.assertIn(value, producer_warnings[0])

    def _check_sanitised_tag_warning(self, value, sanitised, warnings):
        """Text a conversion wrote into a tag is one taxonomy entry of it."""
        tag_warnings = self._reports_matching(warnings, 'Sanitised tag value')
        self.assertEqual(len(tag_warnings), 1)
        for reported in (value, sanitised):
            self.assertIn(reported, tag_warnings[0])

    def _check_shipped_galaxy(self, galaxy, galaxy_type: str):
        # The galaxy goes exactly as misp-galaxy defines it. With a version,
        # a galaxy the first import created would stay a custom one after
        # MISP's galaxy update; with a distribution, the other organisations
        # could not see it.
        self.assertEqual(galaxy.uuid, _SHIPPED_GALAXY_UUIDS[galaxy_type])
        sent = galaxy.to_dict()
        sent.pop('GalaxyCluster', None)
        self.assertEqual(sent, GALAXY_DEFINITIONS[galaxy_type])

    def _check_unusable_tag_warning(self, value, warnings):
        """Text a taxonomy tag has nothing left to carry from writes no tag."""
        tag_warnings = self._reports_matching(warnings, 'Unusable tag value')
        self.assertEqual(len(tag_warnings), 1)
        self.assertIn(value, tag_warnings[0])

    def _check_cluster_tag_by_uuid_warning(self, value, uuid, warnings):
        """A cluster a tag cannot name by value is named by its uuid."""
        tag_warnings = self._reports_matching(
            warnings, 'Sanitised galaxy cluster tag'
        )
        self.assertEqual(len(tag_warnings), 1)
        for reported in (value, uuid):
            self.assertIn(reported, tag_warnings[0])

    def _check_uuid_collision_warning(self, record_uuid, object_ids, warnings):
        """Two STIX ids, one MISP uuid: both records stay, the loss is named."""
        collision_warnings = self._reports_matching(warnings, 'Colliding MISP')
        self.assertEqual(len(collision_warnings), 1)
        self.assertIn(record_uuid, collision_warnings[0])
        for object_id in object_ids:
            self.assertIn(object_id, collision_warnings[0])

    def _check_uuid_collision_warning_absence(self, warnings):
        """STIX ids sharing a uuid part the conversion does not collide on."""
        self.assertEqual(
            self._reports_matching(warnings, 'Colliding MISP'), []
        )

    def _check_absent_identity_report(
            self, reports: dict, object_id: str, identity_id: str):
        """A sighting whose organisation the bundle does not carry is
        reported once, naming both the object and the identity."""
        object_reports = self._reports_matching(reports, object_id)
        self.assertEqual(len(object_reports), 1)
        self.assertIn(identity_id, object_reports[0])

    def _reports_matching(self, reports: dict, message: str) -> list:
        return [
            report for report in self._reported_messages(reports)
            if message in report
        ]

    def _import_bundle_with_unloadable_objects(
            self, bundle, count: int = 1, distinct_types: bool = True,
            debug: bool = False) -> dict:
        # Objects whose type has no loading mapping are recorded as errors and
        # dropped: the partial failure a result dict has to report. With
        # `distinct_types` unset they all share one type, so every dropped
        # object produces the same error message.
        content = json.loads(bundle.serialize())
        content['objects'].extend(
            {
                'type': f'x-unloadable-type-{index if distinct_types else 0}',
                'id': f'x-unloadable-type-{index if distinct_types else 0}'
                      f'--2f2e4b1a-9f3d-4c5e-8a6b-0c1d2e3f4a{index:02d}',
                'created': '2020-10-25T16:22:00.000Z',
                'modified': '2020-10-25T16:22:00.000Z'
            } for index in range(count)
        )
        return self._import_content(content, debug)

    @staticmethod
    def _import_content(content: dict, debug: bool = False) -> dict:
        """Run the entry function on a bundle rewritten as a dict."""
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'rewritten_bundle.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                json.dump(content, f)
            return stix_2_to_misp(
                filename, debug=debug, output_dir=Path(tmp_dir)
            )

    @staticmethod
    def _duplicate_object_ids(bundle, count: int) -> dict:
        # The bundle with duplicate object ids carries one shadowed Indicator;
        # every further pair shares a fresh id, so the bundle produces `count`
        # distinct warnings under its own id - each names the id it is about,
        # the shape a hostile document turns into a warning per object.
        content = json.loads(bundle.serialize())
        _, container, _, indicator = content['objects']
        for index in range(1, count):
            duplicated = dict(
                indicator,
                id=f'indicator--2f2e4b1a-9f3d-4c5e-8a6b-1c1d2e3f4a{index:02d}'
            )
            content['objects'].extend((dict(duplicated), duplicated))
            container['object_refs'].append(duplicated['id'])
        return content

    def _import_bundle_with_duplicated_ids(
            self, bundle, count: int, debug: bool = False) -> dict:
        # The same bundle through the entry function: what a caller converting
        # a file reads back, capped or in full as `debug` says
        return self._import_content(
            self._duplicate_object_ids(bundle, count), debug
        )

    def _parse_bundle_with_duplicated_ids(self, bundle, count: int) -> dict:
        # And driven in memory, the way cti-transmute drives the parser: the
        # Diagnostics are the only summary this path has
        content = self._duplicate_object_ids(bundle, count)
        self.parser.load_stix_bundle(dict_to_stix2(content, allow_custom=True))
        self.parser.parse_stix_bundle()
        return self.parser.diagnostics()

    def _check_record_classification_on_internal_content(self, bundle):
        # Driven in memory on content detection classifies as internal, the way
        # cti-transmute drives the parser: the parser knows its own kind, the
        # caller states what detection found and whether the choice was the
        # operator's. Not overridden, the Internal parser says it was chosen
        # from content - under the bundle id, the identifier loading set
        self.assertEqual(
            self._recorded_classification_warnings(
                InternalSTIX2toMISPParser, bundle, detected=True
            ),
            {bundle.id: [CLASSIFICATION_FROM_CONTENT_WARNING]}
        )
        # An override that agrees with detection records nothing
        self.assertEqual(
            self._recorded_classification_warnings(
                InternalSTIX2toMISPParser, bundle, detected=True, overridden=True
            ),
            {}
        )
        # Overridden to external, the External parser records the
        # disagreement, naming both sides
        self.assertEqual(
            self._recorded_classification_warnings(
                ExternalSTIX2toMISPParser, bundle, detected=True, overridden=True
            ),
            {bundle.id: [CLASSIFICATION_OVERRIDDEN_TO_EXTERNAL_WARNING]}
        )

    def _check_record_classification_on_external_content(self, bundle):
        # The mirror, on content detection does not classify as internal: the
        # External parser, chosen from content or by an agreeing override, is
        # silent; the Internal parser forced on it records the disagreement
        for overridden in (False, True):
            self.assertEqual(
                self._recorded_classification_warnings(
                    ExternalSTIX2toMISPParser, bundle,
                    detected=False, overridden=overridden
                ),
                {}
            )
        self.assertEqual(
            self._recorded_classification_warnings(
                InternalSTIX2toMISPParser, bundle, detected=False, overridden=True
            ),
            {bundle.id: [CLASSIFICATION_OVERRIDDEN_TO_INTERNAL_WARNING]}
        )

    @staticmethod
    def _recorded_classification_warnings(
            parser_class, bundle, detected: bool,
            overridden: bool = False) -> dict:
        # What a fresh parser of that kind has recorded once the bundle is
        # loaded and the classification recorded, as its Diagnostics show it
        parser = parser_class()
        parser.load_stix_bundle(bundle)
        parser.record_classification(detected, overridden=overridden)
        return parser.diagnostics()['warnings']

    def _check_input_path_reduction(self, bundle):
        # The error dict an entry function returns names the input file, never
        # the directory it sits in - the loading failure a caller reads through
        # `parse_stix_content` and the same failure read through the entry
        # function reduce the same way. Two failures, because they leak
        # differently: a missing file embeds the resolved path in the message
        # the operating system raised, malformed content embeds nothing and
        # leaves the prefix the entry function writes itself.
        with TemporaryDirectory() as tmp_dir:
            missing = Path(tmp_dir) / 'missing.json'
            self._check_reduced_input_error(
                stix_2_to_misp(missing, output_dir=Path(tmp_dir)), missing
            )
            malformed = Path(tmp_dir) / 'malformed.json'
            with open(malformed, 'wt', encoding='utf-8') as f:
                f.write(bundle.serialize()[:-4])
            self._check_reduced_input_error(
                stix_2_to_misp(malformed, output_dir=Path(tmp_dir)), malformed
            )

    def _check_reduced_input_error(self, results: dict, filename: Path):
        self.assertIn('errors', results)
        self.assertEqual(len(results['errors']), 1)
        error = results['errors'][0]
        self.assertTrue(error.startswith(f'{filename.name} - '), error)
        self.assertNotIn(str(filename.parent), error)

    def _import_bundle_with_size_limit(self, bundle, max_size: int) -> dict:
        # The size limit is checked on the file the entry point is handed, so
        # what the caller reads back is the error dict naming the limit the
        # document exceeded - no part of the document is parsed.
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'oversized.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                f.write(bundle.serialize())
            return stix_2_to_misp(
                filename, max_size=max_size, output_dir=Path(tmp_dir)
            )

    def _check_object_attribute_uuid(self, attr, object_id, value=None):
        self.assertEqual(
            attr.uuid,
            uuid5(
                UUIDv4,
                f'{object_id} - {attr.object_relation} - {value or attr.value}'
            )
        )

    def _check_attributes_from_indicator_fields(self, attributes, indicator_id):
        for attribute in attributes:
            self.assertTrue(attribute.to_ids)
            self._check_object_attribute_uuid(attribute, indicator_id)

    def _check_attribute_labels(self, attribute, labels):
        if len(labels) == 3:
            type_label, category_label, ids_label = labels
            self.assertEqual(ids_label, f'misp:to_ids="{attribute.to_ids}"')
        else:
            type_label, category_label = labels
        self.assertEqual(type_label, f'misp:type="{attribute.type}"')
        self.assertEqual(category_label, f'misp:category="{attribute.category}"')

    def _check_misp_event_features(self, event, report, published=False):
        self.assertEqual(event.uuid, report.id.split('--')[1])
        self.assertEqual(event.info, report.name)
        self.assertEqual(event.distribution, 0)
        self._assert_multiple_equal(
            event.timestamp, report.created, report.modified
        )
        self.assertEqual(event.published, published)
        return (*event.objects, *event.attributes)

    def _check_misp_event_features_from_grouping(self, event, grouping):
        self.assertEqual(event.uuid, grouping.id.split('--')[1])
        self.assertEqual(event.info, grouping.name)
        self.assertEqual(event.distribution, 0)
        self._assert_multiple_equal(
            event.timestamp, grouping.created, grouping.modified
        )
        return (*event.objects, *event.attributes)

    def _check_tlp_marking_tags(self, attributes, expected_tags):
        # expected_tags maps each marked attribute value to its expected tlp tag.
        self.assertEqual(len(attributes), len(expected_tags))
        for attribute in attributes:
            self.assertIn(attribute.value, expected_tags)
            tag_names = {tag.name for tag in attribute.tags}
            self.assertIn(expected_tags[attribute.value], tag_names)

    def _check_registry_key_value_indicator_fields(self, misp_object, values,
                                                    object_id):
        self.assertEqual(len(misp_object.attributes), 3)
        data, data_type, name = misp_object.attributes
        _data, _data_type, _name = values
        for attribute, relation, value in (
            (data, 'data', _data),
            (data_type, 'data-type', _data_type),
            (name, 'name', _name)
        ):
            self.assertEqual(attribute.type, 'text')
            self.assertEqual(attribute.object_relation, relation)
            self.assertEqual(attribute.value, value)
            self.assertTrue(attribute.to_ids)
            self._check_object_attribute_uuid(attribute, object_id)

    def _check_registry_key_value_fields(self, misp_object, registry_value,
                                         object_id, indicator=None):
        self.assertEqual(len(misp_object.attributes), 3)
        data, data_type, name = misp_object.attributes
        for attribute, relation, value in (
            (data, 'data', registry_value.data),
            (data_type, 'data-type', registry_value.data_type),
            (name, 'name', registry_value.name)
        ):
            self.assertEqual(attribute.type, 'text')
            self.assertEqual(attribute.object_relation, relation)
            self.assertEqual(attribute.value, value)
            if indicator is not None:
                self.assertTrue(attribute.to_ids)
                self.assertEqual(
                    attribute.uuid,
                    uuid5(
                        UUIDv4,
                        f'{indicator.id} - {object_id} - {relation} - {value}'
                    )
                )
            else:
                self.assertEqual(
                    attribute.uuid,
                    uuid5(UUIDv4, f'{object_id} - {relation} - {value}')
                )

    def _check_object_labels(self, misp_object, labels):
        name_label, category_label = labels
        self.assertEqual(name_label, f'misp:name="{misp_object.name}"')
        self.assertEqual(
            category_label,
            f'misp:meta-category="{getattr(misp_object, "meta-category")}"'
        )

    @staticmethod
    def _datetime_to_str(dt_value: datetime) -> str:
        return dt_value.strftime(
            '%Y-%m-%dT%H:%M:%S.%fZ' if dt_value.microsecond != 0
            else '%Y-%m-%dT%H:%M:%SZ'
        )

    @staticmethod
    def _get_data_value(data):
        return b64encode(data.getvalue()).decode()

    def _get_compiled_pattern(self, indicator):
        pattern = self.parser._get_converter('indicator')._compile_stix_pattern(indicator)
        return pattern.comparisons

    @staticmethod
    def _get_pattern_value(pattern):
        return pattern.split(' = ')[1].strip("'")

    def _populate_documentation(self, **kwargs):
        if 'indicator' in kwargs:
            self._populate_indicator_documentation(**kwargs)
        elif 'observed_data' in kwargs:
            self._populate_observed_data_documentation(**kwargs)
        elif 'attack_pattern' in kwargs:
            self._populate_attack_pattern_documentation(**kwargs)
        elif 'course_of_action' in kwargs:
            self._populate_course_of_action_documentation(**kwargs)
        elif 'identity' in kwargs:
            self._populate_identity_documentation(**kwargs)
        elif 'location' in kwargs:
            self._populate_location_documentation(**kwargs)
        elif 'vulnerability' in kwargs:
            self._populate_vulnerability_documentation(**kwargs)
        elif 'malware' in kwargs:
            self._populate_malware_documentation(**kwargs)
        elif 'tool' in kwargs:
            self._populate_tool_documentation(**kwargs)
        elif 'campaign' in kwargs:
            self._populate_campaign_documentation(**kwargs)
        elif 'note' in kwargs:
            self._populate_note_documentation(**kwargs)

    @staticmethod
    def _extract_uuid(object_id):
        return object_id.split('--')[-1]

    @staticmethod
    def _timestamp_from_datetime(datetime_value):
        return int(datetime_value.timestamp())


class TestSTIX20Import(TestSTIX2Import):
    _attributes_v20 = defaultdict(dict)
    _objects_v20 = defaultdict(dict)
    _galaxies_v20 = defaultdict(dict)
    _ext_galaxies_v20 = defaultdict(dict)
    _ext_attributes_v20 = defaultdict(dict)
    _ext_objects_v20 = defaultdict(dict)

    @classmethod
    def tearDownClass(self):
        attributes_documentation = AttributesDocumentationUpdater(
            'stix20_to_misp_attributes',
            self._attributes_v20,
            'import'
        )
        attributes_documentation.check_import_mapping('stix20')
        objects_documentation = ObjectsDocumentationUpdater(
            'stix20_to_misp_objects',
            self._objects_v20,
            'import'
        )
        objects_documentation.check_import_mapping('stix20')
        if self._galaxies_v20:
            galaxies_documentation = GalaxiesDocumentationUpdater(
                'stix20_to_misp_galaxies',
                dict(self._galaxies_v20),
                'import'
            )
            galaxies_documentation.check_import_galaxy_mapping()
        if self._ext_galaxies_v20:
            ext_galaxies_documentation = GalaxiesDocumentationUpdater(
                'external_stix20_to_misp_galaxies',
                dict(self._ext_galaxies_v20),
                'import'
            )
            ext_galaxies_documentation.check_import_galaxy_mapping()
        if self._ext_attributes_v20:
            ext_attributes_documentation = AttributesDocumentationUpdater(
                'external_stix20_to_misp_attributes',
                self._ext_attributes_v20,
                'import'
            )
            ext_attributes_documentation.check_import_mapping('stix20')
        if self._ext_objects_v20:
            ext_objects_documentation = ObjectsDocumentationUpdater(
                'external_stix20_to_misp_objects',
                self._ext_objects_v20,
                'import'
            )
            ext_objects_documentation.check_import_mapping('stix20')

    @staticmethod
    def _invalid_indicator(indicator_id: str) -> dict:
        """An Indicator `stix2` refuses to parse, taking the invalid
        objects path - the pattern is not STIX patterning."""
        return {
            'type': 'indicator', 'id': indicator_id,
            'created': '2020-10-25T16:22:00.000Z',
            'modified': '2020-10-25T16:22:00.000Z',
            'labels': ['malicious-activity'],
            'pattern': 'NOT A VALID PATTERN',
            'valid_from': '2020-10-25T16:22:00.000Z'
        }

    def _load_stix20_content_with_object_refs(
            self, *extra_refs, internal: bool = False, carried: tuple = (),
            unlisted: tuple = ()):
        """A Report listing the given references next to legitimate ones.

        STIX 2.0 keeps its observable objects inside the Observed Data
        carrying them, so an Observed Data reference is the closest a 2.0
        Report gets to referencing an observable object. The objects given as
        `carried` are referenced too, so a reference the bundle does carry an
        object for can be told from one it does not. The objects given as
        `unlisted` are carried but referenced by nothing, the Report's
        `object_refs` included.
        """
        from misp_stix_converter.tools import load_stix2_content
        identity_id = 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f'
        indicator_id = 'indicator--10440d97-42bb-4b17-a439-9dd5e17dd93e'
        observed_data_id = 'observed-data--a12c56ba-5c07-4e0a-90c9-1a1cd7c1e0a4'
        labels = ['misp:type="domain"', 'misp:category="Network activity"']
        report_labels = ['Threat-Report']
        if internal:
            report_labels.append('misp:tool="MISP-STIX-Converter"')
        return load_stix2_content(
            {
                'type': 'bundle', 'spec_version': '2.0',
                'id': 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
                'objects': [
                    {
                        'type': 'identity', 'id': identity_id,
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'CIRCL', 'identity_class': 'organization'
                    },
                    {
                        'type': 'report',
                        'id': 'report--a6ef17d6-91cb-4a05-b10b-2f045daf874c',
                        'created_by_ref': identity_id,
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'MISP-STIX-Converter test event',
                        'published': '2020-10-25T16:22:00Z',
                        'labels': report_labels,
                        'object_refs': [
                            indicator_id, observed_data_id,
                            *(
                                stix_object['id'] for stix_object in carried
                            ),
                            *extra_refs
                        ]
                    },
                    {
                        'type': 'indicator', 'id': indicator_id,
                        'created_by_ref': identity_id,
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'pattern': "[domain-name:value = 'circl.lu']",
                        'valid_from': '2020-10-25T16:22:00.000Z',
                        'labels': labels
                    },
                    {
                        'type': 'observed-data', 'id': observed_data_id,
                        'created_by_ref': identity_id,
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'first_observed': '2020-10-25T16:22:00Z',
                        'last_observed': '2020-10-25T16:22:00Z',
                        'number_observed': 1, 'labels': labels,
                        'objects': {
                            '0': {
                                'type': 'domain-name', 'value': 'misp-project.org'
                            }
                        }
                    },
                    *carried, *unlisted
                ]
            }
        )

    def _populate_galaxy_documentation(self, **kwargs):
        galaxy = kwargs.pop('galaxy')
        stix_name, stix_object = next(iter(kwargs.items()))
        stix_type = stix_object.type
        self._galaxies_v20[stix_type] = {
            'MISP': json.loads(galaxy.to_json()),
            'STIX': json.loads(stix_object.serialize())
        }
        self._galaxies_v20['summary'][stix_type] = _GALAXY_SUMMARY_MAPPING.get(
            stix_type, stix_type
        )

    def _populate_external_galaxy_documentation(self, **kwargs):
        galaxy = kwargs.pop('galaxy')
        stix_name, stix_object = next(iter(kwargs.items()))
        stix_type = stix_object.type
        self._ext_galaxies_v20[stix_type] = {
            'MISP': json.loads(galaxy.to_json()),
            'STIX': json.loads(stix_object.serialize())
        }
        self._ext_galaxies_v20['summary'][stix_type] = _EXT_GALAXY_SUMMARY_MAPPING.get(
            stix_type, stix_type
        )

    def _populate_ext_sdo_documentation(self, **kwargs):
        source = kwargs['source']
        name = kwargs['name'] if 'name' in kwargs else kwargs['misp_object']['name']
        self._ext_objects_v20[name][source] = {
            'MISP': json.loads(kwargs['misp_object'].to_json()),
            'STIX': json.loads(kwargs['stix_object'].serialize())
        }
        if 'summary' in kwargs:
            self._ext_objects_v20['summary'][name] = kwargs['summary']

    def _populate_ext_indicator_documentation(self, **kwargs):
        if 'attribute' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['attribute']['type']
            self._ext_attributes_v20[name]['Indicator'] = {
                'MISP': json.loads(kwargs['attribute'].to_json()),
                'STIX': json.loads(kwargs['indicator'].serialize())
            }
        elif 'misp_object' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['misp_object']['name']
            self._ext_objects_v20[name]['Indicator'] = {
                'MISP': json.loads(kwargs['misp_object'].to_json()),
                'STIX': json.loads(kwargs['indicator'].serialize())
            }
            if 'summary' in kwargs:
                self._ext_objects_v20['summary'][name] = kwargs['summary']

    def _populate_ext_observed_data_documentation(self, **kwargs):
        if 'attribute' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['attribute']['type']
            self._ext_attributes_v20[name]['Observed Data'] = {
                'MISP': json.loads(kwargs['attribute'].to_json()),
                'STIX': self._handle_observed_data_documentation(kwargs['observed_data'])
            }
        elif 'misp_object' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['misp_object']['name']
            self._ext_objects_v20[name]['Observed Data'] = {
                'MISP': json.loads(kwargs['misp_object'].to_json()),
                'STIX': self._handle_observed_data_documentation(kwargs['observed_data'])
            }
            if 'summary' in kwargs:
                self._ext_objects_v20['summary'][name] = kwargs['summary']

    @staticmethod
    def _handle_observed_data_documentation(observed_data):
        if isinstance(observed_data, list):
            return [json.loads(obj.serialize()) for obj in observed_data]
        return json.loads(observed_data.serialize())

    def _populate_attack_pattern_documentation(self, **kwargs):
        if 'misp_object' in kwargs:
            self._objects_v20['attack-pattern']['Attack Pattern'] = {
                'MISP': kwargs['misp_object'],
                'STIX': json.loads(kwargs['attack_pattern'].serialize())
            }

    def _populate_campaign_documentation(self, **kwargs):
        self._attributes_v20['campaign-name']['Campaign'] = {
            'MISP': kwargs['attribute'],
            'STIX': json.loads(kwargs['campaign'].serialize())
        }

    def _populate_course_of_action_documentation(self, **kwargs):
        if 'misp_object' in kwargs:
            self._objects_v20['course-of-action']['Course of Action'] = {
                'MISP': kwargs['misp_object'],
                'STIX': json.loads(kwargs['course_of_action'].serialize())
            }

    def _populate_identity_documentation(self, **kwargs):
        self._objects_v20[kwargs['misp_object']['name']]['Identity'] = {
            'MISP': kwargs['misp_object'],
            'STIX': json.loads(kwargs['identity'].serialize())
        }

    def _populate_indicator_documentation(self, **kwargs):
        if 'attribute' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['attribute']['type']
            self._attributes_v20[name]['Indicator'] = {
                'MISP': kwargs['attribute'],
                'STIX': json.loads(kwargs['indicator'].serialize())
            }
        elif 'misp_object' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['misp_object']['name']
            self._objects_v20[name]['Indicator'] = {
                'MISP': kwargs['misp_object'],
                'STIX': json.loads(kwargs['indicator'].serialize())
            }
            if 'summary' in kwargs:
                self._objects_v20['summary'][name] = kwargs['summary']

    def _populate_malware_documentation(self, **kwargs):
        self._objects_v20[kwargs['name']]['Malware'] = {
            'MISP': kwargs['misp_object'],
            'STIX': json.loads(kwargs['malware'].serialize())
        }

    def _populate_observed_data_documentation(self, **kwargs):
        if 'attribute' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['attribute']['type']
            self._attributes_v20[name]['Observed Data'] = {
                'MISP': kwargs['attribute'],
                'STIX': self._handle_observed_data_documentation(
                    kwargs['observed_data']
                )
            }
        elif 'misp_object' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['misp_object']['name']
            self._objects_v20[name]['Observed Data'] = {
                'MISP': kwargs['misp_object'],
                'STIX': [json.loads(observed_data.serialize()) for observed_data in kwargs['observed_data']]
            }
            if 'summary' in kwargs:
                self._objects_v20['summary'][name] = kwargs['summary']

    def _populate_tool_documentation(self, **kwargs):
        self._objects_v20[kwargs['name']]['Tool'] = {
            'MISP': kwargs['misp_object'],
            'STIX': json.loads(kwargs['tool'].serialize())
        }

    def _populate_vulnerability_documentation(self, **kwargs):
        if 'attribute' in kwargs:
            self._attributes_v20[kwargs['attribute']['type']]['Vulnerability'] = {
                'MISP': kwargs['attribute'],
                'STIX': json.loads(kwargs['vulnerability'].serialize())
            }
        elif 'misp_object' in kwargs:
            self._objects_v20[kwargs['misp_object']['name']]['Vulnerability'] = {
                'MISP': kwargs['misp_object'],
                'STIX': json.loads(kwargs['vulnerability'].serialize())
            }


class TestSTIX21Import(TestSTIX2Import):
    _attributes_v21 = defaultdict(dict)
    _objects_v21 = defaultdict(dict)
    _galaxies_v21 = defaultdict(dict)
    _ext_galaxies_v21 = defaultdict(dict)
    _ext_attributes_v21 = defaultdict(dict)
    _ext_objects_v21 = defaultdict(dict)

    @classmethod
    def tearDownClass(self):
        attributes_documentation = AttributesDocumentationUpdater(
            'stix21_to_misp_attributes',
            self._attributes_v21,
            'import'
        )
        attributes_documentation.check_import_mapping('stix21')
        objects_documentation = ObjectsDocumentationUpdater(
            'stix21_to_misp_objects',
            self._objects_v21,
            'import'
        )
        objects_documentation.check_import_mapping('stix21')
        if self._galaxies_v21:
            galaxies_documentation = GalaxiesDocumentationUpdater(
                'stix21_to_misp_galaxies',
                dict(self._galaxies_v21),
                'import'
            )
            galaxies_documentation.check_import_galaxy_mapping()
        if self._ext_galaxies_v21:
            ext_galaxies_documentation = GalaxiesDocumentationUpdater(
                'external_stix21_to_misp_galaxies',
                dict(self._ext_galaxies_v21),
                'import'
            )
            ext_galaxies_documentation.check_import_galaxy_mapping()
        if self._ext_attributes_v21:
            ext_attributes_documentation = AttributesDocumentationUpdater(
                'external_stix21_to_misp_attributes',
                self._ext_attributes_v21,
                'import'
            )
            ext_attributes_documentation.check_import_mapping('stix21')
        if self._ext_objects_v21:
            ext_objects_documentation = ObjectsDocumentationUpdater(
                'external_stix21_to_misp_objects',
                self._ext_objects_v21,
                'import'
            )
            ext_objects_documentation.check_import_mapping('stix21')

    @staticmethod
    def _bundle_objects(bundle) -> list:
        """The objects of a bundle, as the checks read them by position.

        An Extension Syntax bundle carries the MISP Project identity and the
        MISP Extension definitions after the organisation identity: they are
        left out, so both syntaxes' bundles line up.
        """
        return [
            stix_object for stix_object in bundle.objects
            if stix_object['id'] != MISP_PROJECT_IDENTITY_ID
            and stix_object['type'] != 'extension-definition'
        ]

    @staticmethod
    def _invalid_indicator(indicator_id: str) -> dict:
        """An Indicator `stix2` refuses to parse, taking the invalid
        objects path - the pattern is not STIX patterning."""
        return {
            'type': 'indicator', 'spec_version': '2.1', 'id': indicator_id,
            'created': '2020-10-25T16:22:00.000Z',
            'modified': '2020-10-25T16:22:00.000Z',
            'pattern': 'NOT A VALID PATTERN', 'pattern_type': 'stix',
            'valid_from': '2020-10-25T16:22:00.000Z'
        }

    def _load_stix21_content_with_object_refs(
            self, *extra_refs, internal: bool = False,
            observables: bool = True, carried: tuple = (),
            unlisted: tuple = ()):
        """A Grouping listing the given references next to legitimate ones.

        The observable object is listed next to the Observed Data consuming
        it, which is how a MISP export writes both. Dropping the pair with
        `observables` leaves a bundle carrying no observable object at all -
        the shape an observable reference has nothing to be looked up in.
        The objects given as `carried` are referenced too, so a reference the
        bundle does carry an object for can be told from one it does not. The
        objects given as `unlisted` are carried but referenced by nothing,
        the Grouping's `object_refs` included.
        """
        from misp_stix_converter.tools import load_stix2_content
        identity_id = 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f'
        indicator_id = 'indicator--10440d97-42bb-4b17-a439-9dd5e17dd93e'
        observed_data_id = 'observed-data--a12c56ba-5c07-4e0a-90c9-1a1cd7c1e0a4'
        domain_id = 'domain-name--e5d2e1f0-9b2e-4a9e-8d2e-1f09b2e4a9e8'
        labels = ['misp:type="domain"', 'misp:category="Network activity"']
        grouping_labels = ['Threat-Report']
        if internal:
            grouping_labels.append('misp:tool="MISP-STIX-Converter"')
        observed_data = [
            {
                'type': 'observed-data', 'spec_version': '2.1',
                'id': observed_data_id, 'created_by_ref': identity_id,
                'created': '2020-10-25T16:22:00.000Z',
                'modified': '2020-10-25T16:22:00.000Z',
                'first_observed': '2020-10-25T16:22:00Z',
                'last_observed': '2020-10-25T16:22:00Z',
                'number_observed': 1, 'labels': labels,
                'object_refs': [domain_id]
            },
            {
                'type': 'domain-name', 'spec_version': '2.1',
                'id': domain_id, 'value': 'misp-project.org'
            }
        ] if observables else []
        return load_stix2_content(
            {
                'type': 'bundle',
                'id': 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
                'objects': [
                    {
                        'type': 'identity', 'spec_version': '2.1',
                        'id': identity_id,
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'CIRCL', 'identity_class': 'organization'
                    },
                    {
                        'type': 'grouping', 'spec_version': '2.1',
                        'id': 'grouping--a6ef17d6-91cb-4a05-b10b-2f045daf874c',
                        'created_by_ref': identity_id,
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'MISP-STIX-Converter test event',
                        'context': 'suspicious-activity',
                        'labels': grouping_labels,
                        'object_refs': [
                            indicator_id,
                            *(
                                observable['id']
                                for observable in observed_data
                            ),
                            *(
                                stix_object['id'] for stix_object in carried
                            ),
                            *extra_refs
                        ]
                    },
                    {
                        'type': 'indicator', 'spec_version': '2.1',
                        'id': indicator_id, 'created_by_ref': identity_id,
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'pattern': "[domain-name:value = 'circl.lu']",
                        'pattern_type': 'stix',
                        'valid_from': '2020-10-25T16:22:00.000Z',
                        'labels': labels
                    },
                    *observed_data, *carried, *unlisted
                ]
            }
        )

    def _populate_galaxy_documentation(self, **kwargs):
        galaxy = kwargs.pop('galaxy')
        stix_name, stix_object = next(iter(kwargs.items()))
        stix_type = stix_object.type
        self._galaxies_v21[stix_type] = {
            'MISP': json.loads(galaxy.to_json()),
            'STIX': json.loads(stix_object.serialize())
        }
        self._galaxies_v21['summary'][stix_type] = _GALAXY_SUMMARY_MAPPING.get(
            stix_type, stix_type
        )

    def _check_misp_note(self, misp_note, stix_note):
        self.assertEqual(misp_note.uuid, stix_note.id.split('--')[1])
        self.assertEqual(misp_note.note, stix_note.content)
        self.assertEqual(misp_note.created, stix_note.created)
        self.assertEqual(misp_note.modified, stix_note.modified)
        self.assertEqual(misp_note.language, stix_note.lang)
        self.assertEqual(misp_note.authors, stix_note.authors[0])

    def _check_misp_opinion(self, misp_opinion, stix_opinion):
        self.assertEqual(misp_opinion.uuid, stix_opinion.id.split('--')[1])
        opinion = self._custom_value(stix_opinion, 'x_misp_opinion')
        if opinion is not None:
            self.assertEqual(misp_opinion.opinion, opinion)
        else:
            self.assertEqual(misp_opinion.opinion, self.opinion_mapping(stix_opinion.opinion))
        self.assertEqual(misp_opinion.created, stix_opinion.created)
        self.assertEqual(misp_opinion.modified, stix_opinion.modified)
        self.assertEqual(misp_opinion.comment, stix_opinion.explanation)
        self.assertEqual(misp_opinion.authors, stix_opinion.authors[0])

    def _populate_attack_pattern_documentation(self, **kwargs):
        if 'misp_object' in kwargs:
            self._objects_v21['attack-pattern']['Attack Pattern'] = {
                'MISP': kwargs['misp_object'],
                'STIX': json.loads(kwargs['attack_pattern'].serialize())
            }

    def _populate_campaign_documentation(self, **kwargs):
        self._attributes_v21['campaign-name']['Campaign'] = {
            'MISP': kwargs['attribute'],
            'STIX': json.loads(kwargs['campaign'].serialize())
        }

    def _populate_course_of_action_documentation(self, **kwargs):
        if 'misp_object' in kwargs:
            self._objects_v21['course-of-action']['Course of Action'] = {
                'MISP': kwargs['misp_object'],
                'STIX': json.loads(kwargs['course_of_action'].serialize())
            }

    def _populate_identity_documentation(self, **kwargs):
        self._objects_v21[kwargs['misp_object']['name']]['Identity'] = {
            'MISP': kwargs['misp_object'],
            'STIX': json.loads(kwargs['identity'].serialize())
        }

    def _populate_indicator_documentation(self, **kwargs):
        if 'attribute' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['attribute']['type']
            self._attributes_v21[name]['Indicator'] = {
                'MISP': kwargs['attribute'],
                'STIX': json.loads(kwargs['indicator'].serialize())
            }
        elif 'misp_object' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['misp_object']['name']
            self._objects_v21[name]['Indicator'] = {
                'MISP': kwargs['misp_object'],
                'STIX': json.loads(kwargs['indicator'].serialize())
            }
            if 'summary' in kwargs:
                self._objects_v21['summary'][name] = kwargs['summary']

    def _populate_location_documentation(self, **kwargs):
        self._objects_v21['geolocation']['Location'] = {
            'MISP': kwargs['misp_object'],
            'STIX': json.loads(kwargs['location'].serialize())
        }

    def _populate_malware_documentation(self, **kwargs):
        self._objects_v21[kwargs['name']]['Malware'] = {
            'MISP': kwargs['misp_object'],
            'STIX': json.loads(kwargs['malware'].serialize())
        }

    def _populate_note_documentation(self, **kwargs):
        self._objects_v21['annotation']['Note'] = {
            'MISP': kwargs['misp_object'],
            'STIX': json.loads(kwargs['note'].serialize())
        }

    def _populate_observed_data_documentation(self, **kwargs):
        observables = [json.loads(observable.serialize()) for observable in kwargs['observed_data']]
        if 'attribute' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['attribute']['type']
            self._attributes_v21[name]['Observed Data'] = {
                'MISP': kwargs['attribute'],
                'STIX': observables
            }
        elif 'misp_object' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['misp_object']['name']
            self._objects_v21[name]['Observed Data'] = {
                'MISP': kwargs['misp_object'],
                'STIX': observables
            }
            if 'summary' in kwargs:
                self._objects_v21['summary'][name] = kwargs['summary']

    def _populate_tool_documentation(self, **kwargs):
        self._objects_v21[kwargs['name']]['Tool'] = {
            'MISP': kwargs['misp_object'],
            'STIX': json.loads(kwargs['tool'].serialize())
        }

    def _populate_vulnerability_documentation(self, **kwargs):
        if 'attribute' in kwargs:
            self._attributes_v21[kwargs['attribute']['type']]['Vulnerability'] = {
                'MISP': kwargs['attribute'],
                'STIX': json.loads(kwargs['vulnerability'].serialize())
            }
        elif 'misp_object' in kwargs:
            self._objects_v21[kwargs['misp_object']['name']]['Vulnerability'] = {
                'MISP': kwargs['misp_object'],
                'STIX': json.loads(kwargs['vulnerability'].serialize())
            }

    def _populate_external_galaxy_documentation(self, **kwargs):
        galaxy = kwargs.pop('galaxy')
        stix_name, stix_object = next(iter(kwargs.items()))
        stix_type = stix_object.type
        self._ext_galaxies_v21[stix_type] = {
            'MISP': json.loads(galaxy.to_json()),
            'STIX': json.loads(stix_object.serialize())
        }
        self._ext_galaxies_v21['summary'][stix_type] = _EXT_GALAXY_SUMMARY_MAPPING.get(
            stix_type, stix_type
        )

    def _populate_ext_sdo_documentation(self, **kwargs):
        source = kwargs['source']
        name = kwargs['name'] if 'name' in kwargs else kwargs['misp_object']['name']
        self._ext_objects_v21[name][source] = {
            'MISP': json.loads(kwargs['misp_object'].to_json()),
            'STIX': json.loads(kwargs['stix_object'].serialize())
        }
        if 'summary' in kwargs:
            self._ext_objects_v21['summary'][name] = kwargs['summary']

    def _populate_ext_indicator_documentation(self, **kwargs):
        if 'attribute' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['attribute']['type']
            self._ext_attributes_v21[name]['Indicator'] = {
                'MISP': json.loads(kwargs['attribute'].to_json()),
                'STIX': json.loads(kwargs['indicator'].serialize())
            }
        elif 'misp_object' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['misp_object']['name']
            self._ext_objects_v21[name]['Indicator'] = {
                'MISP': json.loads(kwargs['misp_object'].to_json()),
                'STIX': json.loads(kwargs['indicator'].serialize())
            }
            if 'summary' in kwargs:
                self._ext_objects_v21['summary'][name] = kwargs['summary']

    def _populate_ext_observed_data_documentation(self, **kwargs):
        observables = [json.loads(o.serialize()) for o in kwargs['observed_data']]
        if 'attribute' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['attribute']['type']
            self._ext_attributes_v21[name]['Observed Data'] = {
                'MISP': json.loads(kwargs['attribute'].to_json()),
                'STIX': observables
            }
        elif 'misp_object' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['misp_object']['name']
            self._ext_objects_v21[name]['Observed Data'] = {
                'MISP': json.loads(kwargs['misp_object'].to_json()),
                'STIX': observables
            }
            if 'summary' in kwargs:
                self._ext_objects_v21['summary'][name] = kwargs['summary']

    def _populate_ext_observable_documentation(self, **kwargs):
        if 'attribute' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['attribute']['type']
            self._ext_attributes_v21[name]['Observable'] = {
                'MISP': json.loads(kwargs['attribute'].to_json()),
                'STIX': json.loads(kwargs['observable'].serialize())
            }
        elif 'misp_object' in kwargs:
            name = kwargs['name'] if 'name' in kwargs else kwargs['misp_object']['name']
            self._ext_objects_v21[name]['Observable'] = {
                'MISP': json.loads(kwargs['misp_object'].to_json()),
                'STIX': json.loads(kwargs['observable'].serialize())
            }
            if 'summary' in kwargs:
                self._ext_objects_v21['summary'][name] = kwargs['summary']


class TestExternalSTIX2Import(TestSTIX2Import):
    def setUp(self):
        self.parser = ExternalSTIX2toMISPParser()

    ############################################################################
    #                      MISP GALAXIES CHECKING METHODS                      #
    ############################################################################

    def _check_galaxy_features(self, galaxies, stix_object):
        self.assertEqual(len(galaxies), 1)
        galaxy = galaxies[0]
        self.assertEqual(len(galaxy.clusters), 1)
        cluster = galaxy.clusters[0]
        # Read through the Mapping interface: a typed object and the dict-form
        # one a 2.0 Bundle keeps for a type it does not know both offer it.
        self.assertEqual(
            cluster.uuid,
            uuid5(
                UUIDv4, f"{stix_object['id'].split('--')[1]} - {MISP_org_uuid}"
            )
        )
        galaxy_type = f"stix-{stix_object['type']}"
        self._assert_multiple_equal(galaxy.type, cluster.type, galaxy_type)
        self._check_shipped_galaxy(galaxy, galaxy_type)
        cluster_fields = cluster.to_dict()
        self.assertNotIn('version', cluster_fields)
        self.assertNotIn('collection_uuid', cluster_fields)
        self.assertEqual(cluster.value, stix_object['name'])
        if 'description' in stix_object:
            self.assertEqual(cluster.description, stix_object['description'])
        meta = cluster.meta
        self.assertEqual(
            meta['spec_version'], stix_object.get('spec_version', '2.0')
        )
        for field in ('created', 'modified', 'first_seen', 'last_seen'):
            if field in stix_object:
                dt_value = stix_object[field]
                if isinstance(dt_value, str):
                    dt_value = self._dict_form_timestamp(dt_value)
                self.assertEqual(meta[field], self._datetime_to_str(dt_value))
        return meta

    ############################################################################
    #                    INDICATOR OBJECTS CHECKING METHODS                    #
    ############################################################################

    def _check_artifact_indicator(self, indicator, *attributes):
        for attribute in attributes:
            self.assertTrue(attribute.to_ids)
        mime_type, payload_bin, md5, sha1, sha256 = attributes
        pattern = self._get_compiled_pattern(indicator)
        _mime_type, _payload_bin, _md5, _sha1, _sha256, *_ = (
            value[-1] for value in pattern.get('artifact', [])
        )
        self.assertEqual(mime_type.type, 'mime-type')
        self.assertEqual(mime_type.object_relation, 'mime_type')
        self.assertEqual(mime_type.value, _mime_type)
        self._check_object_attribute_uuid(mime_type, indicator.id)
        self.assertEqual(payload_bin.type, 'attachment')
        self.assertEqual(payload_bin.object_relation, 'payload_bin')
        self.assertEqual(payload_bin.value, indicator.id.split('--')[1])
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(payload_data, _payload_bin)
        self._check_object_attribute_uuid(
            payload_bin, indicator.id, _payload_bin
        )
        self._assert_multiple_equal(md5.type, md5.object_relation, 'md5')
        self.assertEqual(md5.value, _md5)
        self._check_object_attribute_uuid(md5, indicator.id)
        self._assert_multiple_equal(sha1.type, sha1.object_relation, 'sha1')
        self.assertEqual(sha1.value, _sha1)
        self._check_object_attribute_uuid(sha1, indicator.id)
        self._assert_multiple_equal(
            sha256.type, sha256.object_relation, 'sha256'
        )
        self.assertEqual(sha256.value, _sha256)
        self._check_object_attribute_uuid(sha256, indicator.id)

    def _check_as_indicator_attribute(self, indicator, attribute):
        pattern = self._get_compiled_pattern(indicator)
        AS_value = pattern['autonomous-system'][0][-1]
        self.assertTrue(attribute.to_ids)
        self.assertEqual(attribute.type, 'AS')
        self.assertEqual(attribute.value, f'AS{AS_value}')
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.comment, indicator.description)
        self.assertEqual(attribute.timestamp, indicator.modified)

    def _check_asn_indicator_object(self, indicator, misp_object):
        self.assertEqual(misp_object.name, 'asn')
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        self.assertEqual(len(misp_object.attributes), 2)
        self._check_attributes_from_indicator_fields(
            misp_object.attributes, indicator.id
        )
        asn, description = misp_object.attributes
        pattern = self._get_compiled_pattern(indicator)
        _AS, _name = (
            value[-1] for value in pattern.get('autonomous-system', [])
        )
        self.assertEqual(asn.type, 'AS')
        self.assertEqual(asn.object_relation, 'asn')
        self.assertEqual(asn.value, f'AS{_AS}')
        self.assertEqual(description.type, 'text')
        self.assertEqual(description.object_relation, 'description')
        self.assertEqual(description.value, _name)

    def _check_domain_indicator_attribute(self, indicator, attribute):
        pattern = self._get_compiled_pattern(indicator)
        domain_value = pattern['domain-name'][0][-1]
        self.assertTrue(attribute.to_ids)
        self.assertEqual(attribute.type, 'domain')
        self.assertEqual(attribute.value, domain_value)
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.comment, indicator.description)
        self.assertEqual(attribute.timestamp, indicator.modified)

    def _check_domain_ip_indicator_object(self, indicator, misp_object):
        pattern = self._get_compiled_pattern(indicator)
        _domain, _ip = (
            value[-1] for feature in ['domain-name', 'ipv4-addr']
            for value in pattern.get(feature, [])
        )
        self.assertEqual(misp_object.name, 'domain-ip')
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        self._check_attributes_from_indicator_fields(
            misp_object.attributes, indicator.id
        )
        self.assertEqual(len(misp_object.attributes), 2)
        domain, ip = misp_object.attributes
        self._assert_multiple_equal(
            domain.type, domain.object_relation, 'domain'
        )
        self.assertEqual(domain.value, _domain)
        self.assertEqual(ip.type, 'ip-dst')
        self.assertEqual(ip.object_relation, 'ip')
        self.assertEqual(ip.value, _ip)

    def _check_directory_indicator(self, indicator, misp_object):
        pattern = self._get_compiled_pattern(indicator)
        pattern_values = [value[-1] for value in pattern.get('directory', [])]
        self.assertEqual(misp_object.name, 'directory')
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        self.assertEqual(len(misp_object.attributes), 5)
        for attribute, value in zip(misp_object.attributes, pattern_values):
            self.assertTrue(attribute.to_ids)
            self._check_object_attribute_uuid(attribute, indicator.id, value)
        _path, _path_enc, _ctime, _mtime, _atime = pattern_values
        path, path_enc, ctime, mtime, atime = misp_object.attributes
        self.assertEqual(path.type, 'text')
        self.assertEqual(path.object_relation, 'path')
        self.assertEqual(path.value, _path)
        self.assertEqual(path_enc.type, 'text')
        self.assertEqual(path_enc.object_relation, 'path-encoding')
        self.assertEqual(path_enc.value, _path_enc)
        self.assertEqual(ctime.type, 'datetime')
        self.assertEqual(ctime.object_relation, 'creation-time')
        self.assertEqual(ctime.value, self._datetime_from_str(_ctime))
        self.assertEqual(mtime.type, 'datetime')
        self.assertEqual(mtime.object_relation, 'modification-time')
        self.assertEqual(atime.value, self._datetime_from_str(_atime))
        self.assertEqual(atime.type, 'datetime')
        self.assertEqual(atime.object_relation, 'access-time')
        self.assertEqual(mtime.value, self._datetime_from_str(_mtime))

    def _check_email_address_indicator(self, indicator, attribute):
        pattern = self._get_compiled_pattern(indicator)
        address = pattern['email-addr'][0][-1]
        self.assertTrue(attribute.to_ids)
        self.assertEqual(attribute.type, 'email-dst')
        self.assertEqual(attribute.value, address)
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.comment, indicator.description)
        self.assertEqual(attribute.timestamp, indicator.modified)

    def _check_email_message_indicator(self, indicator, misp_object):
        pattern = self._get_compiled_pattern(indicator)
        _date, _subject, _from, _to, _cc, _x_mailer, _, _body = (
            value[-1] for value in pattern.get("email-message", [])
        )
        self.assertEqual(misp_object.name, 'email')
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        self.assertEqual(len(misp_object.attributes), 7)
        for attribute in misp_object.attributes:
            self.assertTrue(attribute.to_ids)
        (send_date, subject, from_addr, to_addr, cc_addr,
         x_mailer, body) = misp_object.attributes
        self.assertEqual(send_date.type, 'datetime')
        self.assertEqual(send_date.object_relation, 'send-date')
        self.assertEqual(send_date.value, self._datetime_from_str(_date))
        self._check_object_attribute_uuid(send_date, indicator.id, _date)
        self.assertEqual(subject.type, 'email-subject')
        self.assertEqual(subject.object_relation, 'subject')
        self.assertEqual(subject.value, _subject)
        self._check_object_attribute_uuid(subject, indicator.id, _subject)
        self.assertEqual(from_addr.type, 'email-src')
        self.assertEqual(from_addr.object_relation, 'from')
        self.assertEqual(from_addr.value, _from)
        self._check_object_attribute_uuid(from_addr, indicator.id, _from)
        self.assertEqual(to_addr.type, 'email-dst')
        self.assertEqual(to_addr.object_relation, 'to')
        self.assertEqual(to_addr.value, _to)
        self._check_object_attribute_uuid(to_addr, indicator.id, _to)
        self.assertEqual(cc_addr.type, 'email-dst')
        self.assertEqual(cc_addr.object_relation, 'cc')
        self.assertEqual(cc_addr.value, _cc)
        self._check_object_attribute_uuid(cc_addr, indicator.id, _cc)
        self.assertEqual(x_mailer.type, 'email-x-mailer')
        self.assertEqual(x_mailer.object_relation, 'x-mailer')
        self.assertEqual(x_mailer.value, _x_mailer)
        self._check_object_attribute_uuid(x_mailer, indicator.id, _x_mailer)
        self._assert_multiple_equal(
            body.type, body.object_relation, 'email-body'
        )
        self.assertEqual(body.value, _body)
        self._check_object_attribute_uuid(body, indicator.id, _body)

    def _check_file_indicator(self, indicator, file_object):
        pattern = self._get_compiled_pattern(indicator)
        _md5, _sha1, _sha256, _size, _name, _name_enc = (
            value[-1] for value in pattern.get('file', [])
        )
        self.assertEqual(file_object.name, 'file')
        self.assertEqual(file_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(file_object.timestamp, indicator.modified)
        self.assertEqual(len(file_object.attributes), 6)
        self._check_attributes_from_indicator_fields(
            file_object.attributes, indicator.id
        )
        md5, sha1, sha256, size, filename, name_enc = file_object.attributes
        self._assert_multiple_equal(md5.type, md5.object_relation, 'md5')
        self.assertEqual(md5.value, _md5)
        self._assert_multiple_equal(sha1.type, sha1.object_relation, 'sha1')
        self.assertEqual(sha1.value, _sha1)
        self._assert_multiple_equal(sha256.type, sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, _sha256)
        self._assert_multiple_equal(size.type, size.object_relation, 'size-in-bytes')
        self.assertEqual(size.value, _size)
        self._assert_multiple_equal(filename.type, filename.object_relation, 'filename')
        self.assertEqual(filename.value, _name)
        self.assertEqual(name_enc.type, 'text')
        self.assertEqual(name_enc.object_relation, 'file-encoding')
        self.assertEqual(name_enc.value, _name_enc)

    def _check_file_pe_indicator(self, indicator, file_object, pe_object, section_object):
        pattern = self._get_compiled_pattern(indicator)
        (_md5, _sha1, _sha256, _sha512, _ssdeep, _size, _filename, _pe_type,
         _number_sections, _section_name, _entropy, _section_md5) = (
            value[-1] for value in pattern.get('file', [])
        )
        self.assertEqual(file_object.name, 'file')
        self.assertEqual(file_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(file_object.timestamp, indicator.modified)
        self.assertEqual(len(file_object.attributes), 7)
        self._check_attributes_from_indicator_fields(
            file_object.attributes, indicator.id
        )
        md5, sha1, sha256, sha512, ssdeep, size, filename = file_object.attributes
        self._assert_multiple_equal(md5.type, md5.object_relation, 'md5')
        self.assertEqual(md5.value, _md5)
        self._assert_multiple_equal(sha1.type, sha1.object_relation, 'sha1')
        self.assertEqual(sha1.value, _sha1)
        self._assert_multiple_equal(sha256.type, sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, _sha256)
        self._assert_multiple_equal(sha512.type, sha512.object_relation, 'sha512')
        self.assertEqual(sha512.value, _sha512)
        self._assert_multiple_equal(ssdeep.type, ssdeep.object_relation, 'ssdeep')
        self.assertEqual(ssdeep.value, _ssdeep)
        self._assert_multiple_equal(size.type, size.object_relation, 'size-in-bytes')
        self.assertEqual(size.value, _size)
        self._assert_multiple_equal(filename.type, filename.object_relation, 'filename')
        self.assertEqual(filename.value, _filename)
        self.assertEqual(pe_object.name, 'pe')
        self.assertEqual(len(pe_object.attributes), 2)
        object_id = f'{indicator.id} - windows-pebinary-ext'
        self._check_attributes_from_indicator_fields(
            pe_object.attributes, object_id
        )
        pe_type, number_sections = pe_object.attributes
        self.assertEqual(pe_type.type, 'text')
        self.assertEqual(pe_type.object_relation, 'type')
        self.assertEqual(pe_type.value, _pe_type)
        self.assertEqual(number_sections.type, 'counter')
        self.assertEqual(number_sections.object_relation, 'number-sections')
        self.assertEqual(number_sections.value, _number_sections)
        self.assertEqual(section_object.name, 'pe-section')
        self.assertEqual(len(section_object.attributes), 3)
        object_id = f'{object_id} - sections - 0'
        self._check_attributes_from_indicator_fields(
            section_object.attributes, object_id
        )
        section_name, entropy, section_md5 = section_object.attributes
        self.assertEqual(section_name.type, 'text')
        self.assertEqual(section_name.object_relation, 'name')
        self.assertEqual(section_name.value, _section_name)
        self.assertEqual(entropy.type, 'float')
        self.assertEqual(entropy.object_relation, 'entropy')
        self.assertEqual(entropy.value, _entropy)
        self.assertEqual(section_md5.type, 'md5')
        self.assertEqual(section_md5.value, _section_md5)

    def _check_ip_address_indicator(self, indicator, attribute):
        pattern = self._get_compiled_pattern(indicator)
        ip_value = pattern['ipv4-addr'][0][-1]
        self.assertTrue(attribute.to_ids)
        self.assertEqual(attribute.type, 'ip-dst')
        self.assertEqual(attribute.value, ip_value)
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.comment, indicator.description)

    def _check_mac_address_indicator(self, indicator, attribute):
        pattern = self._get_compiled_pattern(indicator)
        mac_value = pattern['mac-addr'][0][-1]
        self.assertTrue(attribute.to_ids)
        self.assertEqual(attribute.type, 'mac-address')
        self.assertEqual(attribute.value, mac_value)
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.comment, indicator.description)
        self.assertEqual(attribute.timestamp, indicator.modified)

    def _check_mutex_indicator(self, indicator, attribute):
        pattern = self._get_compiled_pattern(indicator)
        mutex = pattern['mutex'][0][-1]
        self.assertTrue(attribute.to_ids)
        self.assertEqual(attribute.type, 'mutex')
        self.assertEqual(attribute.value, mutex)
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.comment, indicator.description)
        self.assertEqual(attribute.timestamp, indicator.modified)

    def _check_network_traffic_indicator(self, indicator, misp_object):
        pattern = self._get_compiled_pattern(indicator)
        (_src_ip, _dst_ip, _src_port, _dst_port, _protocol1,
         _protocol2, _protocol3, _src_bytes, _dst_bytes) = (
            value[-1] for value in pattern.get('network-traffic', [])
        )
        self.assertEqual(misp_object.name, 'network-traffic')
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        self.assertEqual(len(misp_object.attributes), 9)
        self._check_attributes_from_indicator_fields(
            misp_object.attributes, indicator.id
        )
        (src_ip, dst_ip, src_port, dst_port, protocol1, protocol2,
         protocol3, src_bytes, dst_bytes) = misp_object.attributes
        self.assertEqual(src_ip.type, 'ip-src')
        self.assertEqual(src_ip.object_relation, 'src_ip')
        self.assertEqual(src_ip.value, _src_ip)
        self.assertEqual(dst_ip.type, 'ip-dst')
        self.assertEqual(dst_ip.object_relation, 'dst_ip')
        self.assertEqual(dst_ip.value, _dst_ip)
        self.assertEqual(src_port.type, 'port')
        self.assertEqual(src_port.object_relation, 'src_port')
        self.assertEqual(src_port.value, _src_port)
        self.assertEqual(dst_port.type, 'port')
        self.assertEqual(dst_port.object_relation, 'dst_port')
        self.assertEqual(dst_port.value, _dst_port)
        self.assertEqual(protocol1.type, 'text')
        self.assertEqual(protocol1.object_relation, 'protocol')
        self.assertEqual(protocol1.value, _protocol1)
        self.assertEqual(protocol2.type, 'text')
        self.assertEqual(protocol2.object_relation, 'protocol')
        self.assertEqual(protocol2.value, _protocol2)
        self.assertEqual(protocol3.type, 'text')
        self.assertEqual(protocol3.object_relation, 'protocol')
        self.assertEqual(protocol3.value, _protocol3)
        self.assertEqual(src_bytes.type, 'size-in-bytes')
        self.assertEqual(src_bytes.object_relation, 'src_byte_count')
        self.assertEqual(src_bytes.value, _src_bytes)
        self.assertEqual(dst_bytes.type, 'size-in-bytes')
        self.assertEqual(dst_bytes.object_relation, 'dst_byte_count')
        self.assertEqual(dst_bytes.value, _dst_bytes)

    def _check_network_socket_indicator(self, indicator, misp_object):
        pattern = self._get_compiled_pattern(indicator)
        (_src_ip, _dst_ip, _dst_port, _src_port, _protocol, *_counts,
         _address_family, _socket_type, _) = (
            value[-1] for value in pattern.get('network-traffic', [])
        )
        self.assertEqual(misp_object.name, 'network-socket')
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        self.assertEqual(len(misp_object.attributes), 12)
        self._check_attributes_from_indicator_fields(
            misp_object.attributes[:9], indicator.id
        )
        self._check_attributes_from_indicator_fields(
            misp_object.attributes[9:], f'{indicator.id} - socket-ext'
        )
        (src_ip, dst_ip, dst_port, src_port, protocol, *counts,
         address_family, socket_type, listening) = misp_object.attributes
        self.assertEqual(
            [
                (attribute.type, attribute.object_relation)
                for attribute in counts
            ],
            [
                ('size-in-bytes', 'src-bytes-count'),
                ('size-in-bytes', 'dst-bytes-count'),
                ('counter', 'src-packets-count'),
                ('counter', 'dst-packets-count')
            ]
        )
        self.assertEqual(
            [attribute.value for attribute in counts], _counts
        )
        self._assert_multiple_equal(src_ip.type, src_ip.object_relation, 'ip-src')
        self.assertEqual(src_ip.value, _src_ip)
        self._assert_multiple_equal(dst_ip.type, dst_ip.object_relation, 'ip-dst')
        self.assertEqual(dst_ip.value, _dst_ip)
        self._assert_multiple_equal(dst_port.type, src_port.type, 'port')
        self.assertEqual(dst_port.object_relation, 'dst-port')
        self.assertEqual(dst_port.value, _dst_port)
        self.assertEqual(src_port.object_relation, 'src-port')
        self.assertEqual(src_port.value, _src_port)
        self.assertEqual(protocol.type, 'text')
        self.assertEqual(protocol.object_relation, 'protocol')
        self.assertEqual(protocol.value, _protocol)
        self.assertEqual(address_family.type, 'text')
        self.assertEqual(address_family.object_relation, 'address-family')
        self.assertEqual(address_family.value, _address_family)
        self.assertEqual(socket_type.type, 'text')
        self.assertEqual(socket_type.object_relation, 'socket-type')
        self.assertEqual(socket_type.value, _socket_type)
        self.assertEqual(listening.type, 'text')
        self.assertEqual(listening.object_relation, 'state')
        self.assertEqual(listening.value, 'listening')

    def _check_network_socket_indicator_with_mac_addresses(
            self, indicator, misp_object):
        self.assertEqual(misp_object.name, 'network-socket')
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(
            [
                (attribute.type, attribute.object_relation, attribute.value)
                for attribute in misp_object.attributes
            ],
            [
                ('mac-address', 'mac-src', '00:2b:a0:4f:cc:7e'),
                ('mac-address', 'mac-dst', '00:2b:a0:4f:cc:7f'),
                ('text', 'protocol', 'tcp'),
                ('text', 'address-family', 'AF_INET')
            ]
        )
        self._check_attributes_from_indicator_fields(
            misp_object.attributes[:3], indicator.id
        )
        self._check_attributes_from_indicator_fields(
            misp_object.attributes[3:], f'{indicator.id} - socket-ext'
        )

    def _check_process_indicator(self, indicator, misp_object):
        pattern = self._get_compiled_pattern(indicator)
        pattern_values = [value[-1] for value in pattern.get('process', [])]
        self.assertEqual(misp_object.name, 'process')
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        self.assertEqual(len(misp_object.attributes), 5)
        for attribute, value in zip(misp_object.attributes, pattern_values):
            self.assertTrue(attribute.to_ids)
            self._check_object_attribute_uuid(attribute, indicator.id, value)
        _pid, _name, _cwd, _creation_time, _command_line = pattern_values
        pid, name, cwd, creation_time, command_line = misp_object.attributes
        self.assertEqual(pid.type, 'text')
        self.assertEqual(pid.object_relation, 'pid')
        self.assertEqual(pid.value, _pid)
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, _name)
        self.assertEqual(cwd.type, 'text')
        self.assertEqual(cwd.object_relation, 'current-directory')
        self.assertEqual(cwd.value, _cwd)
        self.assertEqual(creation_time.type, 'datetime')
        self.assertEqual(creation_time.object_relation, 'creation-time')
        self.assertEqual(
            creation_time.value, self._datetime_from_str(_creation_time)
        )
        self.assertEqual(command_line.type, 'text')
        self.assertEqual(command_line.object_relation, 'command-line')
        self.assertEqual(command_line.value, _command_line)

    def _check_registry_key_indicator(self, indicator, misp_object):
        pattern = self._get_compiled_pattern(indicator)
        pattern_values = [
            value[-1] for value in pattern.get('windows-registry-key', [])
        ]
        self.assertEqual(misp_object.name, 'registry-key')
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        self.assertEqual(len(misp_object.attributes), 5)
        for attribute, value in zip(misp_object.attributes, pattern_values):
            self.assertTrue(attribute.to_ids)
            self._check_object_attribute_uuid(attribute, indicator.id, value)
        key, last_modified, name, data, data_type = misp_object.attributes
        _key, _modified_time, _name, _data, _data_type = pattern_values
        self.assertEqual(key.type, 'regkey')
        self.assertEqual(key.object_relation, 'key')
        self.assertEqual(key.value, _key)
        self.assertEqual(last_modified.type, 'datetime')
        self.assertEqual(last_modified.object_relation, 'last-modified')
        self.assertEqual(
            last_modified.value, self._datetime_from_str(_modified_time)
        )
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, _name)
        self.assertEqual(data.type, 'text')
        self.assertEqual(data.object_relation, 'data')
        self.assertEqual(data.value, _data)
        self.assertEqual(data_type.type, 'text')
        self.assertEqual(data_type.object_relation, 'data-type')
        self.assertEqual(data_type.value, _data_type)

    def _check_registry_key_value_indicator(self, indicator, registry_key_object, *value_objects):
        pattern = self._get_compiled_pattern(indicator)
        pattern_values = [
            value[-1] for value in pattern.get("windows-registry-key", [])
        ]
        self.assertEqual(registry_key_object.name, 'registry-key')
        self.assertEqual(registry_key_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(registry_key_object.timestamp, indicator.modified)
        self.assertEqual(len(registry_key_object.attributes), 2)
        for attribute, value in zip(registry_key_object.attributes, pattern_values[:2]):
            self.assertTrue(attribute.to_ids)
            self._check_object_attribute_uuid(attribute, indicator.id, value)
        key, last_modified = registry_key_object.attributes
        _key, _modified_time = pattern_values[:2]
        self.assertEqual(key.type, 'regkey')
        self.assertEqual(key.object_relation, 'key')
        self.assertEqual(key.value, _key)
        self.assertEqual(last_modified.type, 'datetime')
        self.assertEqual(last_modified.object_relation, 'last-modified')
        self.assertEqual(
            last_modified.value, self._datetime_from_str(_modified_time)
        )
        for value_object, values, index in zip(value_objects, zip(*[iter(pattern_values[3:])] * 2), (0, 1)):
            object_id = f'{indicator.id} - values - {index}'
            self.assertEqual(value_object.name, 'registry-key-value')
            self.assertEqual(value_object.uuid, uuid5(UUIDv4, object_id))
            self.assertEqual(value_object.timestamp, indicator.modified)
            self.assertEqual(len(value_object.attributes), 2)
            for attribute, value in zip(value_object.attributes, values):
                self.assertTrue(attribute.to_ids)
                self._check_object_attribute_uuid(attribute, object_id, value)
            name, data = value_object.attributes
            _name, _data = values
            self.assertEqual(name.type, 'text')
            self.assertEqual(name.object_relation, 'name')
            self.assertEqual(name.value, _name)
            self.assertEqual(data.type, 'text')
            self.assertEqual(data.object_relation, 'data')
            self.assertEqual(data.value, _data)

    def _check_software_indicator(self, indicator, misp_object):
        pattern = self._get_compiled_pattern(indicator)
        _name, _cpe, _swid, _language, _vendor, _version = (
            value[-1] for value in pattern.get('software', [])
        )
        self.assertEqual(misp_object.name, 'software')
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        self.assertEqual(len(misp_object.attributes), 6)
        self._check_attributes_from_indicator_fields(
            misp_object.attributes, indicator.id
        )
        name, cpe, swid, language, vendor, version = misp_object.attributes
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, _name)
        self.assertEqual(cpe.type, 'cpe')
        self.assertEqual(cpe.object_relation, 'cpe')
        self.assertEqual(cpe.value, _cpe)
        self.assertEqual(swid.type, 'text')
        self.assertEqual(swid.object_relation, 'swid')
        self.assertEqual(swid.value, _swid)
        self.assertEqual(language.type, 'text')
        self.assertEqual(language.object_relation, 'language')
        self.assertEqual(language.value, _language)
        self.assertEqual(vendor.type, 'text')
        self.assertEqual(vendor.object_relation, 'vendor')
        self.assertEqual(vendor.value, _vendor)
        self.assertEqual(version.type, 'text')
        self.assertEqual(version.object_relation, 'version')
        self.assertEqual(version.value, _version)

    def _check_url_indicator(self, indicator, attribute):
        pattern = self._get_compiled_pattern(indicator)
        value = pattern['url'][0][-1]
        self.assertTrue(attribute.to_ids)
        self.assertEqual(attribute.type, 'url')
        self.assertEqual(attribute.value, value)
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.comment, indicator.description)
        self.assertEqual(attribute.timestamp, indicator.modified)

    def _check_user_account_indicator(self, indicator, misp_object):
        pattern = self._get_compiled_pattern(indicator)
        pattern_values = [value[-1] for value in pattern.get('user-account', [])]
        self.assertEqual(misp_object.name, 'user-account')
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        self.assertEqual(len(misp_object.attributes), 11)
        for attribute, value in zip(misp_object.attributes, pattern_values):
            self.assertTrue(attribute.to_ids)
            self._check_object_attribute_uuid(attribute, indicator.id, value)
        (_user_id, _username, _account_type, _display_name, _is_service_account,
         _privileged, _can_escalate_privs, _created, _password_last_changed,
         _first_login, _last_login) = pattern_values
        (user_id, username, account_type, display_name, is_service_account,
         privileged, can_escalate_privs, created, password_last_changed,
         first_login, last_login) = misp_object.attributes
        self.assertEqual(user_id.type, 'text')
        self.assertEqual(user_id.object_relation, 'user-id')
        self.assertEqual(user_id.value, _user_id)
        self.assertEqual(username.type, 'text')
        self.assertEqual(username.object_relation, 'username')
        self.assertEqual(username.value, _username)
        self.assertEqual(account_type.type, 'text')
        self.assertEqual(account_type.object_relation, 'account-type')
        self.assertEqual(account_type.value, _account_type)
        self.assertEqual(display_name.type, 'text')
        self.assertEqual(display_name.object_relation, 'display-name')
        self.assertEqual(display_name.value, _display_name)
        self.assertEqual(is_service_account.type, 'boolean')
        self.assertEqual(
            is_service_account.object_relation, 'is_service_account'
        )
        self.assertEqual(is_service_account.value, _is_service_account)
        self.assertEqual(privileged.type, 'boolean')
        self.assertEqual(privileged.object_relation, 'privileged')
        self.assertEqual(privileged.value, _privileged)
        self.assertEqual(can_escalate_privs.type, 'boolean')
        self.assertEqual(
            can_escalate_privs.object_relation, 'can_escalate_privs'
        )
        self.assertEqual(can_escalate_privs.value, _can_escalate_privs)
        self.assertEqual(created.type, 'datetime')
        self.assertEqual(created.object_relation, 'created')
        self.assertEqual(created.value, self._datetime_from_str(_created))
        self.assertEqual(password_last_changed.type, 'datetime')
        self.assertEqual(
            password_last_changed.object_relation, 'password_last_changed'
        )
        self.assertEqual(
            password_last_changed.value,
            self._datetime_from_str(_password_last_changed)
        )
        self.assertEqual(first_login.type, 'datetime')
        self.assertEqual(first_login.object_relation, 'first_login')
        self.assertEqual(first_login.value, self._datetime_from_str(_first_login))
        self.assertEqual(last_login.type, 'datetime')
        self.assertEqual(last_login.object_relation, 'last_login')
        self.assertEqual(last_login.value, self._datetime_from_str(_last_login))

    def _check_x509_indicator(self, indicator, misp_object):
        pattern = self._get_compiled_pattern(indicator)
        pattern_values = [value[-1] for value in pattern.get('x509-certificate', [])]
        self.assertEqual(misp_object.name, 'x509')
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        self.assertEqual(len(misp_object.attributes), 14)
        for attribute, value in zip(misp_object.attributes, pattern_values):
            self.assertTrue(attribute.to_ids)
            self._check_object_attribute_uuid(attribute, indicator.id, value)
        (_self_signed, _md5, _sha1, _sha256, _version, _serial_number,
         _signature_algorithm, _issuer, _validity_not_before,
         _validity_not_after, _subject, _pubkey_algorithm, _pubkey_modulus,
         _pubkey_exponent) = pattern_values
        (self_signed, md5, sha1, sha256, version, serial_number,
         signature_algorithm, issuer, validity_not_before, validity_not_after,
         subject, pubkey_algorithm, pubkey_modulus, pubkey_exponent) = misp_object.attributes
        self.assertEqual(self_signed.type, 'boolean')
        self.assertEqual(self_signed.object_relation, 'self_signed')
        self.assertEqual(self_signed.value, _self_signed)
        self._assert_multiple_equal(md5.type, md5.object_relation, 'x509-fingerprint-md5')
        self.assertEqual(md5.value, _md5)
        self._assert_multiple_equal(sha1.type, sha1.object_relation, 'x509-fingerprint-sha1')
        self.assertEqual(sha1.value, _sha1)
        self._assert_multiple_equal(sha256.type, sha256.object_relation, 'x509-fingerprint-sha256')
        self.assertEqual(sha256.value, _sha256)
        self.assertEqual(version.type, 'text')
        self.assertEqual(version.object_relation, 'version')
        self.assertEqual(version.value, _version)
        self.assertEqual(serial_number.type, 'text')
        self.assertEqual(serial_number.object_relation, 'serial-number')
        self.assertEqual(serial_number.value, _serial_number)
        self.assertEqual(signature_algorithm.type, 'text')
        self.assertEqual(
            signature_algorithm.object_relation, 'signature_algorithm'
        )
        self.assertEqual(signature_algorithm.value, _signature_algorithm)
        self.assertEqual(issuer.type, 'text')
        self.assertEqual(issuer.object_relation, 'issuer')
        self.assertEqual(issuer.value, _issuer)
        self.assertEqual(validity_not_before.type, 'datetime')
        self.assertEqual(
            validity_not_before.object_relation, 'validity-not-before'
        )
        self.assertEqual(
            validity_not_before.value,
            self._datetime_from_str(_validity_not_before)
        )
        self.assertEqual(validity_not_after.type, 'datetime')
        self.assertEqual(
            validity_not_after.object_relation, 'validity-not-after'
        )
        self.assertEqual(
            validity_not_after.value,
            self._datetime_from_str(_validity_not_after)
        )
        self.assertEqual(subject.type, 'text')
        self.assertEqual(subject.object_relation, 'subject')
        self.assertEqual(subject.value, _subject)
        self.assertEqual(pubkey_algorithm.type, 'text')
        self.assertEqual(
            pubkey_algorithm.object_relation, 'pubkey-info-algorithm'
        )
        self.assertEqual(pubkey_algorithm.value, _pubkey_algorithm)
        self.assertEqual(pubkey_modulus.type, 'text')
        self.assertEqual(
            pubkey_modulus.object_relation, 'pubkey-info-modulus'
        )
        self.assertEqual(pubkey_modulus.value, _pubkey_modulus)
        self.assertEqual(pubkey_exponent.type, 'text')
        self.assertEqual(
            pubkey_exponent.object_relation, 'pubkey-info-exponent'
        )
        self.assertEqual(pubkey_exponent.value, _pubkey_exponent)

    ############################################################################
    #                  OBSERVED DATA OBJECTS CHECKING METHODS                  #
    ############################################################################

    def _check_archive_file_fields(
            self, misp_object, observable_object, object_id = None):
        if object_id is None:
            object_id = observable_object.id
        self.assertEqual(len(misp_object.attributes), 3)
        sha256, mime_type, filename = misp_object.attributes
        self._assert_multiple_equal(
            sha256.type, sha256.object_relation, 'sha256'
        )
        self.assertEqual(sha256.value, observable_object.hashes['SHA-256'])
        self.assertEqual(
            sha256.uuid,
            uuid5(UUIDv4, f'{object_id} - sha256 - {sha256.value}')
        )
        self.assertEqual(mime_type.type, 'mime-type')
        self.assertEqual(mime_type.object_relation, 'mimetype')
        self.assertEqual(mime_type.value, observable_object.mime_type)
        self.assertEqual(
            mime_type.uuid,
            uuid5(UUIDv4, f'{object_id} - mimetype - {mime_type.value}')
        )
        self._assert_multiple_equal(
            filename.type, filename.object_relation, 'filename'
        )
        self.assertEqual(filename.value, observable_object.name)
        self.assertEqual(
            filename.uuid,
            uuid5(UUIDv4, f'{object_id} - filename - {filename.value}')
        )

    def _check_archive_object_references(self, archive_object, file_object, directory_object):
        self.assertEqual(len(archive_object.references), 2)
        directory_reference, file_reference = archive_object.references
        self.assertEqual(
            directory_reference.referenced_uuid, file_object.uuid
        )
        self.assertEqual(directory_reference.relationship_type, 'contains')
        self.assertEqual(file_reference.referenced_uuid, directory_object.uuid)
        self.assertEqual(file_reference.relationship_type, 'contains')

    def _check_artifact_fields(self, misp_object, artifact, object_id=None):
        if object_id is None:
            object_id = artifact.id
        has_encryption = hasattr(artifact, 'encryption_algorithm')
        self.assertEqual(len(misp_object.attributes), 7 if has_encryption else 6)
        payload_bin, md5, sha1, sha256, decryption = misp_object.attributes[:5]
        mime_type = misp_object.attributes[-1]
        self.assertEqual(payload_bin.type, 'attachment')
        self.assertEqual(payload_bin.object_relation, 'payload_bin')
        self.assertEqual(
            payload_bin.value,
            getattr(artifact, 'id', object_id.split(' - ')[0]).split('--')[1]
        )
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(payload_data, artifact.payload_bin)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{object_id} - payload_bin - {payload_data}')
        )
        hashes = artifact.hashes
        self.assertEqual(md5.type, 'md5')
        self.assertEqual(md5.object_relation, 'md5')
        self.assertEqual(md5.value, hashes['MD5'])
        self.assertEqual(
            md5.uuid, uuid5(UUIDv4, f'{object_id} - md5 - {md5.value}')
        )
        self.assertEqual(sha1.type, 'sha1')
        self.assertEqual(sha1.object_relation, 'sha1')
        self.assertEqual(sha1.value, hashes['SHA-1'])
        self.assertEqual(
            sha1.uuid, uuid5(UUIDv4, f'{object_id} - sha1 - {sha1.value}')
        )
        self.assertEqual(sha256.type, 'sha256')
        self.assertEqual(sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, hashes['SHA-256'])
        self.assertEqual(
            sha256.uuid,
            uuid5(UUIDv4, f'{object_id} - sha256 - {sha256.value}')
        )
        self.assertEqual(decryption.type, 'text')
        self.assertEqual(decryption.object_relation, 'decryption_key')
        self.assertEqual(decryption.value, artifact.decryption_key)
        self.assertEqual(
            decryption.uuid,
            uuid5(UUIDv4, f'{object_id} - decryption_key - {decryption.value}')
        )
        if has_encryption:
            encryption = misp_object.attributes[5]
            self.assertEqual(encryption.type, 'text')
            self.assertEqual(encryption.object_relation, 'encryption_algorithm')
            self.assertEqual(encryption.value, artifact.encryption_algorithm)
            self.assertEqual(
                encryption.uuid,
                uuid5(
                    UUIDv4,
                    f'{object_id} - encryption_algorithm - {encryption.value}'
                )
            )
        self.assertEqual(mime_type.type, 'mime-type')
        self.assertEqual(mime_type.object_relation, 'mime_type')
        self.assertEqual(mime_type.value, artifact.mime_type)
        self.assertEqual(
            mime_type.uuid,
            uuid5(UUIDv4, f'{object_id} - mime_type - {mime_type.value}')
        )

    def _check_artifact_with_url_fields(self, misp_object, artifact,
                                        object_id=None, indicator=None):
        if object_id is None:
            object_id = artifact.id
        self.assertEqual(misp_object.name, 'artifact')
        self.assertEqual(len(misp_object.attributes), 3)
        self._check_attributes_fields(
            'artifact', object_id, *misp_object.attributes, indicator=indicator
        )
        hashes = artifact.hashes
        md5, sha256, url = misp_object.attributes
        self.assertEqual(md5.type, 'md5')
        self.assertEqual(md5.object_relation, 'md5')
        self.assertEqual(md5.value, hashes['MD5'])
        self.assertEqual(sha256.type, 'sha256')
        self.assertEqual(sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, hashes['SHA-256'])
        self.assertEqual(url.type, 'url')
        self.assertEqual(url.object_relation, 'url')
        self.assertEqual(url.value, artifact.url)

    def _check_attributes_fields(self, feature, object_id, *attributes, indicator=None):
        pattern = self._get_compiled_pattern(indicator) if indicator is not None else {}
        pattern_values = [value[-1] for value in pattern.get(feature, [])]
        for attribute in attributes:
            value = attribute.value
            if value in pattern_values:
                self.assertTrue(attribute.to_ids)
                self._check_object_attribute_uuid(
                    attribute, f'{indicator.id} - {object_id}'
                )
                continue
            self.assertFalse(attribute.to_ids)
            self._check_object_attribute_uuid(attribute, object_id)

    def _check_as_fields(self, misp_object, autonomous_system,
                         object_id=None, indicator=None):
        if object_id is None:
            object_id = autonomous_system.id
        self.assertEqual(len(misp_object.attributes), 2)
        pattern = self._get_compiled_pattern(indicator) if indicator is not None else {}
        pattern_values = [value[-1] for value in pattern.get('autonomous-system', [])]
        asn, name = misp_object.attributes
        self.assertEqual(asn.type, 'AS')
        self.assertEqual(asn.object_relation, 'asn')
        self.assertEqual(asn.value, f'AS{autonomous_system.number}')
        if autonomous_system.number in pattern_values:
            self.assertTrue(asn.to_ids)
            self.assertEqual(
                asn.uuid,
                uuid5(
                    UUIDv4,
                    f'{indicator.id} - {object_id} - asn - AS{autonomous_system.number}'
                )
            )
        else:
            self.assertFalse(asn.to_ids)

        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'description')
        self.assertEqual(name.value, autonomous_system.name)
        if autonomous_system.name in pattern_values:
            self.assertTrue(name.to_ids)
            self.assertEqual(
                name.uuid,
                uuid5(
                    UUIDv4,
                    f'{indicator.id} - {object_id} - description - {autonomous_system.name}'
                )
            )
        else:
            self.assertFalse(name.to_ids)

    def _check_content_ref_fields(self, misp_object, artifact, object_id = None):
        if object_id is None:
            object_id = artifact.id
        has_encryption = hasattr(artifact, 'encryption_algorithm')
        self.assertEqual(len(misp_object.attributes), 5 if has_encryption else 4)
        payload_bin, md5, decryption_key = misp_object.attributes[:3]
        mime_type = misp_object.attributes[-1]
        self.assertEqual(payload_bin.type, 'attachment')
        self.assertEqual(payload_bin.object_relation, 'payload_bin')
        self.assertEqual(
            payload_bin.value,
            getattr(artifact, 'id', object_id.split(' - ')[0]).split('--')[1]
        )
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(payload_data, artifact.payload_bin)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{object_id} - payload_bin - {payload_data}')
        )
        self._assert_multiple_equal(md5.type, md5.object_relation, 'md5')
        self.assertEqual(md5.value, artifact.hashes['MD5'])
        self.assertEqual(
            md5.uuid, uuid5(UUIDv4, f'{object_id} - md5 - {md5.value}')
        )
        self.assertEqual(decryption_key.type, 'text')
        self.assertEqual(decryption_key.object_relation, 'decryption_key')
        self.assertEqual(decryption_key.value, artifact.decryption_key)
        self.assertEqual(
            decryption_key.uuid,
            uuid5(
                UUIDv4,
                f'{object_id} - decryption_key - {decryption_key.value}'
            )
        )
        if has_encryption:
            encryption = misp_object.attributes[3]
            self.assertEqual(encryption.type, 'text')
            self.assertEqual(encryption.object_relation, 'encryption_algorithm')
            self.assertEqual(encryption.value, artifact.encryption_algorithm)
            self.assertEqual(
                encryption.uuid,
                uuid5(
                    UUIDv4,
                    f'{object_id} - encryption_algorithm - {encryption.value}'
                )
            )
        self.assertEqual(mime_type.type, 'mime-type')
        self.assertEqual(mime_type.object_relation, 'mime_type')
        self.assertEqual(mime_type.value, artifact.mime_type)
        self.assertEqual(
            mime_type.uuid,
            uuid5(UUIDv4, f'{object_id} - mime_type - {mime_type.value}')
        )

    def _check_creator_user_fields(self, misp_object, user_account, object_id):
        self.assertEqual(len(misp_object.attributes), 4)
        username, account_type, privileged, user_id = misp_object.attributes
        self.assertEqual(username.type, 'text')
        self.assertEqual(username.object_relation, 'username')
        self.assertEqual(username.value, user_account.account_login)
        self.assertEqual(
            username.uuid,
            uuid5(UUIDv4, f'{object_id} - username - {username.value}')
        )
        self.assertEqual(account_type.type, 'text')
        self.assertEqual(account_type.object_relation, 'account-type')
        self.assertEqual(account_type.value, user_account.account_type)
        self.assertEqual(
            account_type.uuid,
            uuid5(UUIDv4, f'{object_id} - account-type - {account_type.value}')
        )
        self.assertEqual(privileged.type, 'boolean')
        self.assertEqual(privileged.object_relation, 'privileged')
        self.assertEqual(privileged.value, user_account.is_privileged)
        self.assertEqual(
            privileged.uuid,
            uuid5(UUIDv4, f'{object_id} - privileged - {privileged.value}')
        )
        self.assertEqual(user_id.type, 'text')
        self.assertEqual(user_id.object_relation, 'user-id')
        self.assertEqual(user_id.value, user_account.user_id)
        self.assertEqual(
            user_id.uuid,
            uuid5(UUIDv4, f'{object_id} - user-id - {user_id.value}')
        )

    def _check_directory_fields(self, misp_object, directory, object_id=None,
                                indicator=None):
        if object_id is None:
            object_id = directory.id
        self.assertEqual(len(misp_object.attributes), 5)
        self._check_attributes_fields(
            'directory', object_id, *misp_object.attributes,
            indicator=indicator
        )
        accessed, created, modified, path, path_enc = misp_object.attributes
        self._assert_multiple_equal(
            accessed.type, created.type, modified.type, 'datetime'
        )
        self.assertEqual(accessed.object_relation, 'access-time')
        self.assertEqual(created.object_relation, 'creation-time')
        self.assertEqual(modified.object_relation, 'modification-time')
        self.assertEqual(path.type, 'text')
        self.assertEqual(path.object_relation, 'path')
        self.assertEqual(path.value, directory.path)
        self.assertEqual(path_enc.type, 'text')
        self.assertEqual(path_enc.object_relation, 'path-encoding')
        self.assertEqual(path_enc.value, directory.path_enc)
        return accessed.value, created.value, modified.value

    def _check_domain_ip_fields(self, misp_object, domain, ipv4, ipv6, *object_ids,
                                indicator=None):
        self.assertEqual(len(misp_object.attributes), 3)
        domain_attribute, ipv4_attribute, ipv6_attribute = misp_object.attributes
        domain_id, ipv4_id, ipv6_id = object_ids

        # Domain attr uses standard UUID, IP attrs use compound UUID with sub-ref IDs
        pattern = self._get_compiled_pattern(indicator) if indicator is not None else {}
        pattern_values = [value[-1] for value in pattern.get('domain-name', [])]

        # Domain attribute (standard UUID)
        if domain.value in pattern_values:
            self.assertTrue(domain_attribute.to_ids)
            self.assertEqual(
                domain_attribute.uuid,
                uuid5(
                    UUIDv4,
                    f'{indicator.id} - {domain_id} - domain - {domain.value}'
                )
            )
        else:
            self.assertFalse(domain_attribute.to_ids)
            self.assertEqual(
                domain_attribute.uuid,
                uuid5(UUIDv4, f'{domain_id} - domain - {domain_attribute.value}')
            )

        # IP attributes (compound UUID with sub-ref IDs - keep manual checks)
        self._assert_multiple_equal(
            ipv4_attribute.type, ipv6_attribute.type, 'ip-dst'
        )
        self._assert_multiple_equal(
            ipv4_attribute.object_relation, ipv6_attribute.object_relation, 'ip'
        )
        self.assertEqual(ipv4_attribute.value, ipv4.value)
        if ipv4.value in pattern_values:
            self.assertTrue(ipv4_attribute.to_ids)
            self.assertEqual(
                ipv4_attribute.uuid,
                uuid5(
                    UUIDv4,
                    f'{indicator.id} - {ipv4_id} - ip - {ipv4.value}'
                )
            )
        else:
            self.assertFalse(ipv4_attribute.to_ids)
            self.assertEqual(
                ipv4_attribute.uuid,
                uuid5(UUIDv4, f'{ipv4_id} - ip - {ipv4.value}')
            )
        self.assertEqual(ipv6_attribute.value, ipv6.value)
        self.assertFalse(ipv6_attribute.to_ids)
        self.assertEqual(
            ipv6_attribute.uuid,
            uuid5(UUIDv4, f'{ipv6_id} - ip - {ipv6.value}')
        )

    def _check_email_artifact_object_fields(self, misp_object, artifact, artifact_id = None):
        if artifact_id is None:
            artifact_id = artifact.id
        self.assertEqual(len(misp_object.attributes), 3)
        payload_bin, sha256, mime_type = misp_object.attributes
        self.assertEqual(payload_bin.type, 'attachment')
        self.assertEqual(payload_bin.object_relation, 'payload_bin')
        self.assertEqual(
            payload_bin.value, artifact_id.split('--')[1].split(' - ')[0]
        )
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(payload_data,artifact.payload_bin)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{artifact_id} - payload_bin - {payload_data}')
        )
        self._assert_multiple_equal(
            sha256.type, sha256.object_relation, 'sha256'
        )
        self.assertEqual(sha256.value, artifact.hashes['SHA-256'])
        self.assertEqual(
            sha256.uuid,
            uuid5(UUIDv4, f'{artifact_id} - sha256 - {sha256.value}')
        )
        self.assertEqual(mime_type.type, 'mime-type')
        self.assertEqual(mime_type.object_relation, 'mime_type')
        self.assertEqual(mime_type.value, artifact.mime_type)
        self.assertEqual(
            mime_type.uuid,
            uuid5(UUIDv4, f'{artifact_id} - mime_type - {mime_type.value}')
        )

    def _check_email_file_object_fields(self, misp_object, _file, file_id = None):
        if file_id is None:
            file_id = _file.id
        self.assertEqual(len(misp_object.attributes), 2)
        sha256, filename = misp_object.attributes
        self._assert_multiple_equal(
            sha256.type, sha256.object_relation, 'sha256'
        )
        self.assertEqual(sha256.value, _file.hashes['SHA-256'])
        self.assertEqual(
            sha256.uuid, uuid5(UUIDv4, f'{file_id} - sha256 - {sha256.value}')
        )
        self._assert_multiple_equal(
            filename.type, filename.object_relation, 'filename'
        )
        self.assertEqual(filename.value, _file.name)
        self.assertEqual(
            filename.uuid,
            uuid5(UUIDv4, f'{file_id} - filename - {filename.value}')
        )

    def _check_email_object_fields(
            self, misp_object, email_message, from_address,
            to_address, cc_address, message_id, from_id, to_id, cc_id,
            indicator=None):
        self.assertEqual(len(misp_object.attributes), 12)
        send_date, header, subject, x_mailer, received_ip, *addresses, body = misp_object.attributes

        pattern = self._get_compiled_pattern(indicator) if indicator is not None else {}
        pattern_values = [value[-1] for value in pattern.get("email-message", [])]

        self.assertEqual(send_date.type, 'datetime')
        self.assertEqual(send_date.object_relation, 'send-date')
        self.assertEqual(send_date.value, email_message.date)
        self.assertFalse(send_date.to_ids)
        self.assertEqual(
            send_date.uuid,
            uuid5(UUIDv4, f'{message_id} - send-date - {send_date.value}')
        )
        self.assertEqual(header.type, 'email-header')
        self.assertEqual(header.object_relation, 'header')
        self.assertEqual(header.value, email_message.received_lines[0])
        self.assertFalse(header.to_ids)
        self.assertEqual(
            header.uuid,
            uuid5(UUIDv4, f'{message_id} - header - {header.value}')
        )
        self.assertEqual(subject.type, 'email-subject')
        self.assertEqual(subject.object_relation, 'subject')
        self.assertEqual(subject.value, email_message.subject)
        if subject.value in pattern_values:
            self.assertTrue(subject.to_ids)
            self.assertEqual(
                subject.uuid,
                uuid5(
                    UUIDv4,
                    f'{indicator.id} - {message_id} - subject - {subject.value}'
                )
            )
        else:
            self.assertFalse(subject.to_ids)
            self.assertEqual(
                subject.uuid,
                uuid5(UUIDv4, f'{message_id} - subject - {subject.value}')
            )
        additional_header_fields = email_message.additional_header_fields
        self.assertEqual(x_mailer.type, 'email-x-mailer')
        self.assertEqual(x_mailer.object_relation, 'x-mailer')
        self.assertEqual(x_mailer.value, additional_header_fields.get('X-Mailer'))
        self.assertFalse(x_mailer.to_ids)
        self.assertEqual(x_mailer.uuid, uuid5(UUIDv4, f'{message_id} - x-mailer - {x_mailer.value}'))
        self.assertEqual(received_ip.type, 'ip-src')
        self.assertEqual(received_ip.object_relation, 'received-header-ip')
        self.assertEqual(
            received_ip.value, additional_header_fields['X-Originating-IP']
        )
        self.assertFalse(received_ip.to_ids)
        self.assertEqual(
            received_ip.uuid,
            uuid5(UUIDv4, f'{message_id} - received-header-ip - {received_ip.value}')
        )
        _from, from_name, _to, to_name, _cc, cc_name = addresses
        self.assertEqual(_from.type, 'email-src')
        self.assertEqual(_from.object_relation, 'from')
        self.assertEqual(_from.value, from_address.value)
        if from_address.value in pattern_values:
            self.assertTrue(_from.to_ids)
            self.assertEqual(
                _from.uuid,
                uuid5(
                    UUIDv4, f'{indicator.id} - {from_id} - from - {_from.value}'
                )
            )
        else:
            self.assertFalse(_from.to_ids)
            self.assertEqual(
                _from.uuid, uuid5(UUIDv4, f'{from_id} - from - {_from.value}')
            )
        self.assertEqual(from_name.type, 'email-src-display-name')
        self.assertEqual(from_name.object_relation, 'from-display-name')
        self.assertEqual(from_name.value, from_address.display_name)
        self.assertFalse(from_name.to_ids)
        self.assertEqual(
            from_name.uuid,
            uuid5(UUIDv4, f'{from_id} - from-display-name - {from_name.value}')
        )
        self._assert_multiple_equal(_to.type, _cc.type, 'email-dst')
        self.assertEqual(_to.object_relation, 'to')
        self.assertEqual(_to.value, to_address.value)
        self.assertFalse(_to.to_ids)
        self.assertEqual(_to.uuid, uuid5(UUIDv4, f'{to_id} - to - {_to.value}'))
        self._assert_multiple_equal(
            to_name.type, cc_name.type, 'email-dst-display-name'
        )
        self.assertEqual(to_name.object_relation, 'to-display-name')
        self.assertEqual(to_name.value, to_address.display_name)
        self.assertFalse(to_name.to_ids)
        self.assertEqual(
            to_name.uuid,
            uuid5(UUIDv4, f'{to_id} - to-display-name - {to_name.value}')
        )
        self.assertEqual(_cc.object_relation, 'cc')
        self.assertEqual(_cc.value, cc_address.value)
        self.assertFalse(_cc.to_ids)
        self.assertEqual(_cc.uuid, uuid5(UUIDv4, f'{cc_id} - cc - {_cc.value}'))
        self.assertEqual(cc_name.object_relation, 'cc-display-name')
        self.assertEqual(cc_name.value, cc_address.display_name)
        self.assertFalse(cc_name.to_ids)
        self.assertEqual(
            cc_name.uuid,
            uuid5(UUIDv4, f'{cc_id} - cc-display-name - {cc_name.value}')
        )
        self._assert_multiple_equal(
            body.type, body.object_relation, 'email-body'
        )
        self.assertEqual(body.value, email_message.body_multipart[0].body)
        self.assertFalse(body.to_ids)
        self.assertEqual(
            body.uuid,
            uuid5(
                UUIDv4,
                f'{message_id} - body_multipart - 0 - '
                f'email-body - {body.value}'
            )
        )

    def _check_file_fields(self, misp_object, observable_object, object_id=None,
                           indicator=None):
        if object_id is None:
            object_id = observable_object.id
        self.assertEqual(len(misp_object.attributes), 6)
        self._check_attributes_fields(
            'file', object_id, *misp_object.attributes,
            indicator=indicator
        )
        md5, sha1, sha256, filename, encoding, size = misp_object.attributes
        hashes = observable_object.hashes
        self._assert_multiple_equal(md5.type, md5.object_relation, 'md5')
        self.assertEqual(md5.value, hashes['MD5'])
        self._assert_multiple_equal(sha1.type, sha1.object_relation, 'sha1')
        self.assertEqual(sha1.value, hashes['SHA-1'])
        self._assert_multiple_equal(
            sha256.type, sha256.object_relation, 'sha256'
        )
        self.assertEqual(sha256.value, hashes['SHA-256'])
        self._assert_multiple_equal(
            filename.type, filename.object_relation, 'filename'
        )
        self.assertEqual(filename.value, observable_object.name)
        self.assertEqual(encoding.type, 'text')
        self.assertEqual(encoding.object_relation, 'file-encoding')
        self.assertEqual(encoding.value, observable_object.name_enc)
        self._assert_multiple_equal(
            size.type, size.object_relation, 'size-in-bytes'
        )
        self.assertEqual(size.value, observable_object.size)

    def _check_file_object_references(self, file_object, directory_object, artifact_object):
        self.assertEqual(len(file_object.references), 1)
        file_reference = file_object.references[0]
        self.assertEqual(file_reference.referenced_uuid, directory_object.uuid)
        self.assertEqual(file_reference.relationship_type, 'contained-in')
        self.assertEqual(len(artifact_object.references), 1)
        artifact_reference = artifact_object.references[0]
        self.assertEqual(artifact_reference.referenced_uuid, file_object.uuid)
        self.assertEqual(artifact_reference.relationship_type, 'content-of')

    def _check_file_with_pe_fields(self, misp_object, file_object, object_id = None):
        if object_id is None:
            object_id = file_object.id
        self.assertEqual(len(misp_object.attributes), 7)
        md5, sha1, sha256, sha512, ssdeep, filename, size = misp_object.attributes
        hashes = file_object.hashes
        self._assert_multiple_equal(md5.type, md5.object_relation, 'md5')
        self.assertEqual(md5.value, hashes['MD5'])
        self.assertEqual(
            md5.uuid, uuid5(UUIDv4, f'{object_id} - md5 - {md5.value}')
        )
        self._assert_multiple_equal(sha1.type, sha1.object_relation, 'sha1')
        self.assertEqual(sha1.value, hashes['SHA-1'])
        self.assertEqual(
            sha1.uuid, uuid5(UUIDv4, f'{object_id} - sha1 - {sha1.value}')
        )
        self._assert_multiple_equal(sha256.type, sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, hashes['SHA-256'])
        self.assertEqual(
            sha256.uuid, uuid5(UUIDv4, f'{object_id} - sha256 - {sha256.value}')
        )
        self._assert_multiple_equal(sha512.type, sha512.object_relation, 'sha512')
        self.assertEqual(sha512.value, hashes['SHA-512'])
        self.assertEqual(
            sha512.uuid, uuid5(UUIDv4, f'{object_id} - sha512 - {sha512.value}')
        )
        self._assert_multiple_equal(ssdeep.type, ssdeep.object_relation, 'ssdeep')
        self.assertEqual(ssdeep.value, hashes.get('SSDEEP') or hashes.get('ssdeep'))
        self.assertEqual(
            ssdeep.uuid, uuid5(UUIDv4, f'{object_id} - ssdeep - {ssdeep.value}')
        )
        self._assert_multiple_equal(filename.type, filename.object_relation, 'filename')
        self.assertEqual(filename.value, file_object.name)
        self.assertEqual(
            filename.uuid,
            uuid5(UUIDv4, f'{object_id} - filename - {filename.value}')
        )
        self._assert_multiple_equal(size.type, size.object_relation, 'size-in-bytes')
        self.assertEqual(size.value, file_object.size)
        self.assertEqual(
            size.uuid,
            uuid5(UUIDv4, f'{object_id} - size-in-bytes - {size.value}')
        )

    def _check_payload_object_fields(self, misp_object, artifact, object_id=None):
        if object_id is None:
            object_id = artifact.id
        self.assertEqual(misp_object.name, 'artifact')
        self.assertEqual(len(misp_object.attributes), 3)
        md5, sha256, url = misp_object.attributes
        hashes = artifact.hashes
        self.assertEqual(md5.type, 'md5')
        self.assertEqual(md5.object_relation, 'md5')
        self.assertEqual(md5.value, hashes['MD5'])
        self.assertEqual(
            md5.uuid, uuid5(UUIDv4, f'{object_id} - md5 - {md5.value}')
        )
        self.assertEqual(sha256.type, 'sha256')
        self.assertEqual(sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, hashes['SHA-256'])
        self.assertEqual(
            sha256.uuid, uuid5(UUIDv4, f'{object_id} - sha256 - {sha256.value}')
        )
        self._assert_multiple_equal(url.type, url.object_relation, 'url')
        self.assertEqual(url.value, artifact.url)
        self.assertEqual(
            url.uuid, uuid5(UUIDv4, f'{object_id} - url - {url.value}')
        )

    def _check_pe_fields(self, misp_object, pe_extension, object_id):
        self.assertEqual(len(misp_object.attributes), 3)
        compilation_timestamp, number_of_sections, pe_type = misp_object.attributes
        self.assertEqual(compilation_timestamp.type, 'datetime')
        self.assertEqual(compilation_timestamp.object_relation, 'compilation-timestamp')
        self.assertEqual(compilation_timestamp.value, pe_extension.time_date_stamp)
        self.assertEqual(
            compilation_timestamp.uuid,
            uuid5(
                UUIDv4,
                f'{object_id} - compilation-timestamp'
                f' - {compilation_timestamp.value}'
            )
        )
        self.assertEqual(number_of_sections.type, 'counter')
        self.assertEqual(number_of_sections.object_relation, 'number-sections')
        self.assertEqual(number_of_sections.value, pe_extension.number_of_sections)
        self.assertEqual(
            number_of_sections.uuid,
            uuid5(
                UUIDv4,
                f'{object_id} - number-sections - {number_of_sections.value}'
            )
        )
        self.assertEqual(pe_type.type, 'text')
        self.assertEqual(pe_type.object_relation, 'type')
        self.assertEqual(pe_type.value, pe_extension.pe_type)
        self.assertEqual(
            pe_type.uuid, uuid5(UUIDv4, f'{object_id} - type - {pe_type.value}')
        )

    def _check_pe_section_fields(self, misp_object, pe_section, object_id):
        self.assertEqual(len(misp_object.attributes), 4)
        entropy, name, size, md5 = misp_object.attributes
        self.assertEqual(entropy.type, 'float')
        self.assertEqual(entropy.object_relation, 'entropy')
        self.assertEqual(entropy.value, pe_section.entropy)
        self.assertEqual(
            entropy.uuid,
            uuid5(UUIDv4, f'{object_id} - entropy - {entropy.value}')
        )
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, pe_section.name)
        self.assertEqual(
            name.uuid, uuid5(UUIDv4, f'{object_id} - name - {name.value}')
        )
        self._assert_multiple_equal(size.type, size.object_relation, 'size-in-bytes')
        self.assertEqual(size.value, pe_section.size)
        self.assertEqual(
            size.uuid,
            uuid5(UUIDv4, f'{object_id} - size-in-bytes - {size.value}')
        )
        self._assert_multiple_equal(md5.type, md5.object_relation, 'md5')
        self.assertEqual(md5.value, pe_section.hashes['MD5'])
        self.assertEqual(
            md5.uuid, uuid5(UUIDv4, f'{object_id} - md5 - {md5.value}')
        )

    def _check_process_child_fields(self, misp_object, process, object_id = None):
        if object_id is None:
            object_id = process.id
        self.assertEqual(len(misp_object.attributes), 2)
        name, pid = misp_object.attributes
        self._assert_multiple_equal(name.type, pid.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, process.name)
        self.assertEqual(
            name.uuid, uuid5(UUIDv4, f'{object_id} - name - {name.value}')
        )
        self.assertEqual(pid.object_relation, 'pid')
        self.assertEqual(pid.value, process.pid)
        self.assertEqual(
            pid.uuid, uuid5(UUIDv4, f'{object_id} - pid - {pid.value}')
        )

    def _check_process_image_reference_fields(self, misp_object, file_object, object_id = None):
        if object_id is None:
            object_id = file_object.id
        self.assertEqual(len(misp_object.attributes), 4)
        mimetype, filename, encoding, size = misp_object.attributes
        self.assertEqual(mimetype.type, 'mime-type')
        self.assertEqual(mimetype.object_relation, 'mimetype')
        self.assertEqual(mimetype.value, file_object.mime_type)
        self.assertEqual(
            mimetype.uuid,
            uuid5(UUIDv4, f'{object_id} - mimetype - {mimetype.value}')
        )
        self._assert_multiple_equal(
            filename.type, filename.object_relation, 'filename'
        )
        self.assertEqual(filename.value, file_object.name)
        self.assertEqual(
            filename.uuid,
            uuid5(UUIDv4, f'{object_id} - filename - {filename.value}')
        )
        self.assertEqual(encoding.type, 'text')
        self.assertEqual(encoding.object_relation, 'file-encoding')
        self.assertEqual(encoding.value, file_object.name_enc)
        self.assertEqual(
            encoding.uuid,
            uuid5(UUIDv4, f'{object_id} - file-encoding - {encoding.value}')
        )
        self._assert_multiple_equal(
            size.type, size.object_relation, 'size-in-bytes'
        )
        self.assertEqual(size.value, file_object.size)
        self.assertEqual(
            size.uuid,
            uuid5(UUIDv4, f'{object_id} - size-in-bytes - {size.value}')
        )

    def _check_process_multiple_fields(self, misp_object, process,
                                       object_id=None, indicator=None):
        if object_id is None:
            object_id = process.id
        self.assertEqual(len(misp_object.attributes), 3)
        self._check_attributes_fields(
            'process', object_id, *misp_object.attributes,
            indicator=indicator
        )
        hidden, name, pid = misp_object.attributes
        self.assertEqual(hidden.type, 'boolean')
        self.assertEqual(hidden.object_relation, 'hidden')
        self.assertEqual(hidden.value, process.is_hidden)
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, process.name)
        self.assertEqual(pid.type, 'text')
        self.assertEqual(pid.object_relation, 'pid')
        self.assertEqual(pid.value, process.pid)

    def _check_process_object_references(self, process, parent, child, image1, image2):
        self.assertEqual(len(process.references), 3)
        binary_ref, child_ref, parent_ref = process.references
        self.assertEqual(binary_ref.referenced_uuid, image1.uuid)
        self.assertEqual(binary_ref.relationship_type, 'executes')
        self.assertEqual(child_ref.referenced_uuid, parent.uuid)
        self.assertEqual(child_ref.relationship_type, 'child-of')
        self.assertEqual(parent_ref.referenced_uuid, child.uuid)
        self.assertEqual(parent_ref.relationship_type, 'parent-of')
        self.assertEqual(len(parent.references), 1)
        reference = parent.references[0]
        self.assertEqual(reference.referenced_uuid, image2.uuid)
        self.assertEqual(reference.relationship_type, 'executes')

    def _check_process_parent_fields(self, misp_object, process, object_id = None):
        if object_id is None:
            object_id = process.id
        self.assertEqual(len(misp_object.attributes), 6)
        command_line, creation_time, directory, name, pid, variables = misp_object.attributes
        self._assert_multiple_equal(
            command_line.type, directory.type, name.type, pid.type,
            variables.type, 'text'
        )
        self.assertEqual(command_line.object_relation, 'command-line')
        self.assertEqual(command_line.value, process.command_line)
        self.assertEqual(
            command_line.uuid,
            uuid5(UUIDv4, f'{object_id} - command-line - {command_line.value}')
        )
        self.assertEqual(creation_time.type, 'datetime')
        self.assertEqual(creation_time.object_relation, 'creation-time')
        self.assertEqual(
            creation_time.value,
            process.created if hasattr(process, 'created') else process.created_time
        )
        self.assertEqual(
            creation_time.uuid,
            uuid5(
                UUIDv4, f'{object_id} - creation-time - {creation_time.value}'
            )
        )
        self.assertEqual(directory.object_relation, 'current-directory')
        self.assertEqual(directory.value, process.cwd)
        self.assertEqual(
            directory.uuid,
            uuid5(
                UUIDv4, f'{object_id} - current-directory - {directory.value}'
            )
        )
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, process.name)
        self.assertEqual(
            name.uuid, uuid5(UUIDv4, f'{object_id} - name - {name.value}')
        )
        self.assertEqual(pid.object_relation, 'pid')
        self.assertEqual(pid.value, process.pid)
        self.assertEqual(
            pid.uuid, uuid5(UUIDv4, f'{object_id} - pid - {pid.value}')
        )
        self.assertEqual(variables.object_relation, 'environment-variables')
        self.assertEqual(
            variables.value,
            ' - '.join(
                f'{key}: {value}' for key, value in
                process.environment_variables.items()
            )
        )
        self.assertEqual(
            variables.uuid,
            uuid5(
                UUIDv4,
                f'{object_id} - environment-variables - {variables.value}'
            )
        )

    def _check_process_single_fields(self, misp_object, process, object_id = None):
        if object_id is None:
            object_id = process.id
        self.assertEqual(len(misp_object.attributes), 3)
        command_line, name, pid = misp_object.attributes
        self._assert_multiple_equal(command_line.type, name.type, pid.type, 'text')
        self.assertEqual(command_line.object_relation, 'command-line')
        self.assertEqual(command_line.value, process.command_line)
        self.assertEqual(
            command_line.uuid,
            uuid5(UUIDv4, f'{object_id} - command-line - {command_line.value}')
        )
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, process.name)
        self.assertEqual(
            name.uuid, uuid5(UUIDv4, f'{object_id} - name - {name.value}')
        )
        self.assertEqual(pid.object_relation, 'pid')
        self.assertEqual(pid.value, process.pid)
        self.assertEqual(
            pid.uuid, uuid5(UUIDv4, f'{object_id} - pid - {pid.value}')
        )

    def _check_registry_key_fields(self, misp_object, registry_key,
                                    object_id=None, indicator=None):
        if object_id is None:
            object_id = registry_key.id
        self.assertEqual(len(misp_object.attributes), 2)
        self._check_attributes_fields(
            'windows-registry-key', object_id, *misp_object.attributes,
            indicator=indicator
        )
        key, modified = misp_object.attributes
        self.assertEqual(key.type, 'regkey')
        self.assertEqual(key.object_relation, 'key')
        self.assertEqual(key.value, registry_key.key)
        self.assertEqual(modified.type, 'datetime')
        self.assertEqual(modified.object_relation, 'last-modified')
        return modified

    def _check_registry_key_with_values_fields(self, misp_object, registry_key,
                                                object_id=None, indicator=None):
        if object_id is None:
            object_id = registry_key.id
        self.assertEqual(len(misp_object.attributes), 5)
        self._check_attributes_fields(
            'windows-registry-key', object_id, *misp_object.attributes,
            indicator=indicator
        )
        key, modified, data, data_type, name = misp_object.attributes
        self.assertEqual(key.type, 'regkey')
        self.assertEqual(key.object_relation, 'key')
        self.assertEqual(key.value, registry_key.key)
        self.assertEqual(modified.type, 'datetime')
        self.assertEqual(modified.object_relation, 'last-modified')
        registry_value = registry_key['values'][0]
        self.assertEqual(data.type, 'text')
        self.assertEqual(data.object_relation, 'data')
        self.assertEqual(data.value, registry_value.data)
        self.assertEqual(data_type.type, 'text')
        self.assertEqual(data_type.object_relation, 'data-type')
        self.assertEqual(data_type.value, registry_value.data_type)
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, registry_value.name)
        return modified

    def _check_software_fields(self, misp_object, software, object_id=None,
                               indicator=None):
        if object_id is None:
            object_id = software.id
        self.assertEqual(len(misp_object.attributes), 4)
        self._check_attributes_fields(
            'software', object_id, *misp_object.attributes,
            indicator=indicator
        )
        language, name, vendor, version = misp_object.attributes
        self.assertEqual(language.type, 'text')
        self.assertEqual(language.object_relation, 'language')
        self.assertEqual(language.value, software.languages[0])
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, software.name)
        self.assertEqual(vendor.type, 'text')
        self.assertEqual(vendor.object_relation, 'vendor')
        self.assertEqual(vendor.value, software.vendor)
        self.assertEqual(version.type, 'text')
        self.assertEqual(version.object_relation, 'version')
        self.assertEqual(version.value, software.version)

    def _check_software_with_swid_fields(self, misp_object, software, object_id = None):
        if object_id is None:
            object_id = software.id
        self.assertEqual(misp_object.name, 'software')
        self.assertEqual(len(misp_object.attributes), 8)
        cpe, lang1, lang2, lang3, name, swid, vendor, version = misp_object.attributes
        self._assert_multiple_equal(cpe.type, cpe.object_relation, 'cpe')
        self.assertEqual(cpe.value, software.cpe)
        self.assertEqual(
            cpe.uuid, uuid5(UUIDv4, f'{object_id} - cpe - {cpe.value}')
        )
        language1, language2, language3 = software.languages
        self._assert_multiple_equal(lang1.type, lang2.type, lang3.type, 'text')
        self._assert_multiple_equal(
            lang1.object_relation, lang2.object_relation,
            lang3.object_relation, 'language'
        )
        self.assertEqual(lang1.value, language1)
        self.assertEqual(
            lang1.uuid, uuid5(UUIDv4, f'{object_id} - language - {lang1.value}')
        )
        self.assertEqual(lang2.value, language2)
        self.assertEqual(
            lang2.uuid, uuid5(UUIDv4, f'{object_id} - language - {lang2.value}')
        )
        self.assertEqual(lang3.value, language3)
        self.assertEqual(
            lang3.uuid, uuid5(UUIDv4, f'{object_id} - language - {lang3.value}')
        )
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, software.name)
        self.assertEqual(
            name.uuid, uuid5(UUIDv4, f'{object_id} - name - {name.value}')
        )
        self.assertEqual(swid.type, 'text')
        self.assertEqual(swid.object_relation, 'swid')
        self.assertEqual(swid.value, software.swid)
        self.assertEqual(
            swid.uuid, uuid5(UUIDv4, f'{object_id} - swid - {swid.value}')
        )
        self.assertEqual(vendor.type, 'text')
        self.assertEqual(vendor.object_relation, 'vendor')
        self.assertEqual(vendor.value, software.vendor)
        self.assertEqual(
            vendor.uuid, uuid5(UUIDv4, f'{object_id} - vendor - {vendor.value}')
        )
        self.assertEqual(version.type, 'text')
        self.assertEqual(version.object_relation, 'version')
        self.assertEqual(version.value, software.version)
        self.assertEqual(
            version.uuid,
            uuid5(UUIDv4, f'{object_id} - version - {version.value}')
        )

    def _check_user_account_extension_fields(self, attributes, extension, object_id):
        group_id, group, home_dir, shell = attributes
        self._assert_multiple_equal(
            group_id.type, group.type, home_dir.type, shell.type, 'text'
        )
        self.assertEqual(group_id.object_relation, 'group-id')
        self.assertEqual(group_id.value, extension.gid)
        self.assertEqual(
            group_id.uuid,
            uuid5(UUIDv4, f'{object_id} - group-id - {group_id.value}')
        )
        self.assertEqual(group.object_relation, 'group')
        self.assertEqual(group.value, extension.groups[0])
        self.assertEqual(
            group.uuid, uuid5(UUIDv4, f'{object_id} - group - {group.value}')
        )
        self.assertEqual(home_dir.object_relation, 'home_dir')
        self.assertEqual(home_dir.value, extension.home_dir)
        self.assertEqual(
            home_dir.uuid,
            uuid5(UUIDv4, f'{object_id} - home_dir - {home_dir.value}')
        )
        self.assertEqual(shell.object_relation, 'shell')
        self.assertEqual(shell.value, extension.shell)
        self.assertEqual(
            shell.uuid, uuid5(UUIDv4, f'{object_id} - shell - {shell.value}')
        )

    def _check_user_account_fields(self, attributes, user_account,
                                    object_id=None, indicator=None):
        if object_id is None:
            object_id = user_account.id
        self._check_attributes_fields(
            'user-account', object_id, *attributes,
            indicator=indicator
        )
        username, account_type, escalate, display_name, privileged, service, user_id = attributes
        self._assert_multiple_equal(
            username.type, account_type.type, display_name.type, user_id.type, 'text'
        )
        self._assert_multiple_equal(
            escalate.type, privileged.type, service.type, 'boolean'
        )
        self.assertEqual(username.object_relation, 'username')
        self.assertEqual(username.value, user_account.account_login)
        self.assertEqual(account_type.object_relation, 'account-type')
        self.assertEqual(account_type.value, user_account.account_type)
        self.assertEqual(escalate.object_relation, 'can_escalate_privs')
        self.assertEqual(escalate.value, user_account.can_escalate_privs)
        self.assertEqual(display_name.object_relation, 'display-name')
        self.assertEqual(display_name.value, user_account.display_name)
        self.assertEqual(privileged.object_relation, 'privileged')
        self.assertEqual(privileged.value, user_account.is_privileged)
        self.assertEqual(service.object_relation, 'is_service_account')
        self.assertEqual(service.value, user_account.is_service_account)
        self.assertEqual(user_id.object_relation, 'user-id')
        self.assertEqual(user_id.value, user_account.user_id)

    def _check_user_account_timeline_fields(self, attributes, user_account, object_id = None):
        if object_id is None:
            object_id = user_account.id
        created, first_login, last_login = attributes
        self._assert_multiple_equal(
            created.type, first_login.type, last_login.type, 'datetime'
        )
        self.assertEqual(created.object_relation, 'created')
        self.assertEqual(created.value, user_account.account_created)
        self.assertEqual(
            created.uuid,
            uuid5(UUIDv4, f'{object_id} - created - {created.value}')
        )
        self.assertEqual(first_login.object_relation, 'first_login')
        self.assertEqual(first_login.value, user_account.account_first_login)
        self.assertEqual(
            first_login.uuid,
            uuid5(UUIDv4, f'{object_id} - first_login - {first_login.value}')
        )
        self.assertEqual(last_login.object_relation, 'last_login')
        self.assertEqual(last_login.value, user_account.account_last_login)
        self.assertEqual(
            last_login.uuid,
            uuid5(UUIDv4, f'{object_id} - last_login - {last_login.value}')
        )

    def _check_user_account_twitter_fields(
            self, misp_object, user_account, object_id=None, indicator=None):
        if object_id is None:
            object_id = user_account.id
        self.assertEqual(len(misp_object.attributes), 4)
        self._check_attributes_fields(
            'user-account', object_id, *misp_object.attributes,
            indicator=indicator
        )
        username, account_type, display_name, user_id = misp_object.attributes
        self._assert_multiple_equal(
            username.type, account_type.type, display_name.type,
            user_id.type, 'text'
        )
        self.assertEqual(username.object_relation, 'username')
        self.assertEqual(username.value, user_account.account_login)
        self.assertEqual(account_type.object_relation, 'account-type')
        self.assertEqual(account_type.value, user_account.account_type)
        self.assertEqual(display_name.object_relation, 'display-name')
        self.assertEqual(display_name.value, user_account.display_name)
        self.assertEqual(user_id.object_relation, 'user-id')
        self.assertEqual(user_id.value, user_account.user_id)

    def _check_wrapped_attribute(self, attribute, object_id, indicator_id=None):
        reference = f'{attribute.object_relation} - {attribute.value}'
        if indicator_id is None:
            self.assertFalse(attribute.to_ids)
            self.assertEqual(
                attribute.uuid, uuid5(UUIDv4, f'{object_id} - {reference}')
            )
        else:
            self.assertTrue(attribute.to_ids)
            self.assertEqual(
                attribute.uuid,
                uuid5(UUIDv4, f'{indicator_id} - {object_id} - {reference}')
            )

    def _check_wrapped_attributes(self, object_id, *attributes):
        for attribute in attributes:
            self._check_wrapped_attribute(attribute, object_id)

    def _check_wrapped_email_object(self, misp_object, object_id, from_id, to_id,
                                    cc_id, artifact_id, file_id, indicator=None):
        self.assertEqual(len(misp_object.attributes), 12)
        (*attributes, received_header_ip, from_addr, from_dn, to_addr, to_dn,
         cc_addr, cc_dn, body) = misp_object.attributes

        pattern = self._get_compiled_pattern(indicator) if indicator is not None else {}
        pattern_values = [value[-1] for value in pattern.get('email-message', [])]

        for attribute in attributes:
            if attribute.value in pattern_values:
                self.assertTrue(attribute.to_ids)
                self.assertEqual(
                    attribute.uuid,
                    uuid5(
                        UUIDv4,
                        f'{indicator.id} - {object_id} - '
                        f'{attribute.object_relation} - {attribute.value}'
                    )
                )
                continue
            self.assertFalse(attribute.to_ids)
            self.assertEqual(
                attribute.uuid,
                uuid5(
                    UUIDv4,
                    f'{object_id} - {attribute.object_relation} - {attribute.value}'
                )
            )
        self._check_wrapped_attribute(
            from_addr, f'{object_id} - {from_id}',
            indicator_id=indicator.id if from_addr.value in pattern_values else None
        )
        self._check_wrapped_attribute(to_addr, f'{object_id} - {to_id}')
        self._check_wrapped_attribute(to_dn, f'{object_id} - {to_id}')
        self._check_wrapped_attribute(cc_addr, f'{object_id} - {cc_id}')
        self._check_wrapped_attribute(cc_dn, f'{object_id} - {cc_id}')
        self._check_wrapped_attribute(body, f'{object_id} - body_multipart - 0')
        self.assertEqual(len(misp_object.references), 2)
        artifact_ref, file_ref = misp_object.references
        self.assertEqual(artifact_ref.referenced_uuid, artifact_id)
        self.assertEqual(file_ref.referenced_uuid, file_id)
        self._assert_multiple_equal(
            artifact_ref.relationship_type,
            file_ref.relationship_type,
            'contains'
        )
        return received_header_ip, from_dn

    def _check_wrapped_network_traffic_object(
            self, misp_object, object_id, src_id, dst_id, n_attributes,
            *references, indicator=None):
        self.assertEqual(len(misp_object.attributes), n_attributes)

        pattern = self._get_compiled_pattern(indicator) if indicator is not None else {}
        pattern_values = [value[-1] for value in pattern.get('network-traffic', [])]
        *attributes, src_ip, dst_ip = misp_object.attributes
        for attribute in attributes:
            value = (
                attribute.value.lower()
                if isinstance(attribute.value, str)
                else attribute.value
            )
            if value in pattern_values:
                self.assertTrue(attribute.to_ids)
                self.assertEqual(
                    attribute.uuid,
                    uuid5(
                        UUIDv4,
                        f'{indicator.id} - {object_id} - '
                        f'{attribute.object_relation} - {attribute.value}'
                    )
                )
            else:
                self.assertFalse(attribute.to_ids)
                self.assertEqual(
                    attribute.uuid,
                    uuid5(
                        UUIDv4,
                        f'{object_id} - {attribute.object_relation} - {attribute.value}'
                    )
                )
        if src_ip.value in pattern_values:
            self.assertTrue(src_ip.to_ids)
            self.assertEqual(
                src_ip.uuid,
                uuid5(
                    UUIDv4,
                    f'{indicator.id} - {object_id} - '
                    f'{src_id} - src_ip - {src_ip.value}'
                )
            )
        else:
            self.assertFalse(src_ip.to_ids)
            self.assertEqual(
                src_ip.uuid,
                uuid5(
                    UUIDv4,
                    f'{object_id} - {src_id} - src_ip - {src_ip.value}'
                )
            )
        if dst_ip.value in pattern_values:
            self.assertTrue(dst_ip.to_ids)
            self.assertEqual(
                dst_ip.uuid,
                uuid5(
                    UUIDv4,
                    f'{indicator.id} - {object_id} - '
                    f'{dst_id} - dst_ip - {dst_ip.value}'
                )
            )
        else:
            self.assertFalse(dst_ip.to_ids)
            self.assertEqual(
                dst_ip.uuid,
                uuid5(
                    UUIDv4,
                    f'{object_id} - {dst_id} - dst_ip - {dst_ip.value}'
                )
            )
        self.assertEqual(len(misp_object.references), len(references))
        for reference, (ref_id, relation) in zip(misp_object.references, references):
            self.assertEqual(reference.referenced_uuid, ref_id)
            self.assertEqual(reference.relationship_type, relation)

    def _check_x509_fields(self, misp_object, x509, object_id=None,
                           indicator=None):
        if object_id is None:
            object_id = x509.id
        self.assertEqual(len(misp_object.attributes), 14)
        self._check_attributes_fields(
            'x509-certificate', object_id, *misp_object.attributes,
            indicator=indicator
        )
        (md5, sha1, sha256, signed, issuer, serial_number, signature,
         subject, key_algo, key_exponent, key_modulus, not_after,
         not_before, version) = misp_object.attributes
        hashes = x509.hashes
        self._assert_multiple_equal(
            md5.type, md5.object_relation, 'x509-fingerprint-md5'
        )
        self.assertEqual(md5.value, hashes['MD5'])
        self._assert_multiple_equal(
            sha1.type, sha1.object_relation, 'x509-fingerprint-sha1'
        )
        self.assertEqual(sha1.value, hashes['SHA-1'])
        self._assert_multiple_equal(
            sha256.type, sha256.object_relation, 'x509-fingerprint-sha256'
        )
        self.assertEqual(sha256.value, hashes['SHA-256'])
        self.assertEqual(signed.type, 'boolean')
        self.assertEqual(signed.object_relation, 'self_signed')
        self.assertEqual(signed.value, x509.is_self_signed)
        self.assertEqual(issuer.type, 'text')
        self.assertEqual(issuer.object_relation, 'issuer')
        self.assertEqual(issuer.value, x509.issuer)
        self.assertEqual(serial_number.type, 'text')
        self.assertEqual(serial_number.object_relation, 'serial-number')
        self.assertEqual(serial_number.value, x509.serial_number)
        self.assertEqual(signature.type, 'text')
        self.assertEqual(signature.object_relation, 'signature_algorithm')
        self.assertEqual(signature.value, x509.signature_algorithm)
        self.assertEqual(subject.type, 'text')
        self.assertEqual(subject.object_relation, 'subject')
        self.assertEqual(subject.value, x509.subject)
        self.assertEqual(key_algo.type, 'text')
        self.assertEqual(key_algo.object_relation, 'pubkey-info-algorithm')
        self.assertEqual(key_algo.value, x509.subject_public_key_algorithm)
        self.assertEqual(key_exponent.type, 'text')
        self.assertEqual(key_exponent.object_relation, 'pubkey-info-exponent')
        self.assertEqual(key_exponent.value, x509.subject_public_key_exponent)
        self.assertEqual(key_modulus.type, 'text')
        self.assertEqual(key_modulus.object_relation, 'pubkey-info-modulus')
        self.assertEqual(key_modulus.value, x509.subject_public_key_modulus)
        self.assertEqual(not_before.type, 'datetime')
        self.assertEqual(not_before.object_relation, 'validity-not-before')
        self.assertEqual(not_before.value, x509.validity_not_before)
        self.assertEqual(not_after.type, 'datetime')
        self.assertEqual(not_after.object_relation, 'validity-not-after')
        self.assertEqual(not_after.value, x509.validity_not_after)
        self.assertEqual(version.type, 'text')
        self.assertEqual(version.object_relation, 'version')
        self.assertEqual(version.value, x509.version)


class TestInternalSTIX2Import(TestSTIX2Import):
    def setUp(self):
        self.parser = InternalSTIX2toMISPParser()

    ################################################################################
    #                    GALAXY META KEY FOLD CHECKING FUNCTIONS                   #
    ################################################################################

    def _check_dash_meta_fields_are_frozen(self):
        # The list serves the bundles exported before the channel and nothing
        # else: it no longer follows the corpus, and an entry added to it would
        # force `-` on a custom cluster key that folds to the same name.
        self.assertEqual(
            sorted(InternalSTIX2Mapping.dash_meta_fields()),
            sorted(_FROZEN_DASH_META_FIELDS)
        )

    def _round_trip_galaxy_cluster_meta(
            self, export_parser, event: dict, edit_channel=None,
            keep_dash_meta_fields: bool = False) -> dict:
        # One galaxy cluster through the export and back, into a fresh parser
        # so the diagnostics are this round trip's own. `dash_meta_fields` is
        # emptied unless a test asks for it: a key coming back spelled as MISP
        # had it then proves the channel alone carried the spelling.
        # `edit_channel` rewrites the channel of every object carrying one
        # before the import reads it, for the bundles no export produces - one
        # from before the channel, or one whose channel has gone stale.
        export_parser.parse_misp_event(event['Event'])
        bundle = export_parser.bundle
        if edit_channel is not None:
            bundle = self._rewrite_original_names(bundle, edit_channel)
        self.parser = InternalSTIX2toMISPParser()
        with ExitStack() as stack:
            if not keep_dash_meta_fields:
                stack.enter_context(
                    patch.object(
                        InternalSTIX2Mapping, 'dash_meta_fields',
                        classmethod(lambda cls: ())
                    )
                )
            self.parser.load_stix_bundle(bundle)
            self.parser.parse_stix_bundle()
        return dict(self.parser.misp_event.galaxies[0].clusters[0].meta)

    @staticmethod
    def _meta_elements(value) -> list:
        # MISP holds a meta value as key / value elements: one value and a
        # list of one are the same content, whichever the export wrote
        return value if isinstance(value, list) else [value]

    @staticmethod
    def _rewrite_original_names(
            bundle, edit_channel, channel_name=_ORIGINAL_NAMES_PROPERTY):
        """The same bundle, with every channel passed through `edit_channel`.

        :param bundle: the exported bundle
        :param edit_channel: takes the channel of one object and returns the
            channel to write, or `None` to drop the property
        :param channel_name: the property holding the channel
        """
        def rewritten(stix_object):
            if channel_name not in stix_object:
                return stix_object
            fields = {
                field: value for field, value in stix_object.items()
                if field != channel_name
            }
            channel = edit_channel(stix_object[channel_name])
            if channel is not None:
                fields[channel_name] = channel
            return type(stix_object)(**fields, allow_custom=True)

        return type(bundle)(
            *(rewritten(stix_object) for stix_object in bundle.objects),
            allow_custom=True
        )

    def _check_galaxy_meta_keys_round_trip(self, export_parser):
        """Every leftover meta key back as MISP spelled it, channel only."""
        from .test_events import (
            get_event_with_galaxy_meta_keys_outside_the_charset)
        event = get_event_with_galaxy_meta_keys_outside_the_charset()
        expected = event['Event']['Galaxy'][0]['GalaxyCluster'][0]['meta']
        meta = self._round_trip_galaxy_cluster_meta(export_parser, event)
        for key, value in expected.items():
            self.assertIn(key, meta)
            if key != 'synonyms':
                self.assertEqual(
                    self._meta_elements(meta[key]), self._meta_elements(value)
                )
        self.assertEqual(dict(self.parser.warnings), {})
        self.assertEqual(dict(self.parser.errors), {})

    def _check_custom_galaxy_meta_keys_round_trip(self, export_parser):
        """The `meta` keys of a custom galaxy cluster, channel only."""
        from .test_events import (
            get_event_with_custom_galaxy_meta_keys_outside_the_dictionary_charset)
        event = (
            get_event_with_custom_galaxy_meta_keys_outside_the_dictionary_charset()
        )
        expected = event['Event']['Galaxy'][0]['GalaxyCluster'][0]['meta']
        meta = self._round_trip_galaxy_cluster_meta(export_parser, event)
        self.assertEqual(
            {key: self._meta_elements(value) for key, value in meta.items()},
            {key: self._meta_elements(value) for key, value in expected.items()}
        )
        self.assertEqual(dict(self.parser.warnings), {})
        self.assertEqual(dict(self.parser.errors), {})

    def _check_pre_channel_galaxy_meta_keys(self, export_parser):
        """A bundle with no channel reads as it did: the list restores the `-`
        of the names it lists, every other key keeps its folded spelling."""
        from .test_events import (
            get_event_with_galaxy_meta_keys_outside_the_charset)
        event = get_event_with_galaxy_meta_keys_outside_the_charset()
        meta = self._round_trip_galaxy_cluster_meta(
            export_parser, event, edit_channel=lambda channel: None,
            keep_dash_meta_fields=True
        )
        # `cfr-type-of-incident` is listed, so its `-` comes back
        self.assertIn('cfr-type-of-incident', meta)
        # the rest imports folded
        for key in ('capital', 'origin_storm_0558', 'procedure_examples'):
            self.assertIn(key, meta)
        for key in ('Capital', 'origin:Storm-0558', 'Procedure Examples'):
            self.assertNotIn(key, meta)
        self.assertEqual(dict(self.parser.errors), {})

    def _check_unknown_original_names_entry(self, export_parser):
        """A channel entry naming nothing the object carries is reported."""
        from .test_events import (
            get_event_with_galaxy_meta_keys_outside_the_charset)
        event = get_event_with_galaxy_meta_keys_outside_the_charset()
        meta = self._round_trip_galaxy_cluster_meta(
            export_parser, event,
            edit_channel=lambda channel: {
                **channel, 'x_misp_never_written': 'Never Written'
            }
        )
        # The entry is ignored, the keys the object does carry are unaffected
        self.assertNotIn('Never Written', meta)
        self.assertEqual(meta['Capital'], 'Tehran')
        reports = self._reports_matching(
            self.parser.warnings, _ORIGINAL_NAMES_PROPERTY
        )
        self.assertEqual(len(reports), 1, reports)
        self.assertIn('"x_misp_never_written"', reports[0])
        self.assertEqual(dict(self.parser.errors), {})

    def _check_unknown_original_names_entry_on_a_custom_galaxy(
            self, export_parser, channel_name=_ORIGINAL_NAMES_PROPERTY):
        """The same report on the custom galaxy cluster path, where the
        channel spells `meta` keys rather than property names."""
        from .test_events import (
            get_event_with_custom_galaxy_meta_keys_outside_the_dictionary_charset)
        event = (
            get_event_with_custom_galaxy_meta_keys_outside_the_dictionary_charset()
        )
        expected = event['Event']['Galaxy'][0]['GalaxyCluster'][0]['meta']
        meta = self._round_trip_galaxy_cluster_meta(
            export_parser, event,
            edit_channel=lambda channel: {
                **channel, 'never-written': 'Never Written'
            }
        )
        self.assertNotIn('Never Written', meta)
        self.assertEqual(
            {key: self._meta_elements(value) for key, value in meta.items()},
            {key: self._meta_elements(value) for key, value in expected.items()}
        )
        reports = self._reports_matching(self.parser.warnings, channel_name)
        self.assertEqual(len(reports), 1, reports)
        self.assertIn('"never-written"', reports[0])
        self.assertEqual(dict(self.parser.errors), {})

    def _check_colliding_galaxy_meta_keys_round_trip(self, export_parser):
        """On a collision the channel carries one spelling: the one whose
        value the surviving property holds, whichever of the two that is."""
        from copy import deepcopy
        from .test_events import _BASE_EVENT, _TEST_THREAT_ACTOR_GALAXY
        # `TTP` last: the changed key wins, so the channel spells it `TTP`
        # and the import gives that back. `ttp` last: the unchanged key wins,
        # the channel has nothing to say, and `ttp` comes back folded - which
        # is its own spelling. Either way one value is lost.
        for order, survivor in ((('ttp', 'TTP'), 'TTP'), (('TTP', 'ttp'), 'ttp')):
            event = deepcopy(_BASE_EVENT)
            galaxy = deepcopy(_TEST_THREAT_ACTOR_GALAXY)
            meta = galaxy['GalaxyCluster'][0]['meta']
            for key in order:
                meta[key] = [f'value of {key}']
            event['Event']['Galaxy'] = [galaxy]
            imported = self._round_trip_galaxy_cluster_meta(
                export_parser, event
            )
            self.assertEqual(
                self._meta_elements(imported[survivor]),
                [f'value of {survivor}']
            )
            self.assertEqual(
                [key for key in imported if key.lower() == 'ttp'], [survivor]
            )

    ################################################################################
    #                      CLUSTER TAG CHECKING FUNCTIONS                          #
    ################################################################################

    @staticmethod
    def _cluster_tag_names(record) -> set:
        return {
            tag.name for tag in record.tags
            if tag.name.startswith('misp-galaxy:')
        }

    def _check_cluster_tag(
            self, bundle, tag_name: str, kept: bool = True) -> list:
        """Every record the cluster is attached to is tagged `tag_name`, and
        the imported cluster keeps it as its own tag when `kept`."""
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        [attribute] = event.attributes
        [misp_object] = event.objects
        clusters = []
        for record in (attribute, *misp_object.attributes):
            self.assertEqual(self._cluster_tag_names(record), {tag_name})
            [galaxy] = record.galaxies
            [cluster] = galaxy.clusters
            self.assertEqual(
                cluster.get('tag_name'), tag_name if kept else None
            )
            clusters.append(cluster)
        return clusters

    @staticmethod
    def _with_event_label(bundle, label: str):
        # The bundle with its Report or Grouping labelled `label` as well, as
        # the export writes the tag of a cluster the event holds when one of
        # its records holds it too
        content = json.loads(bundle.serialize())
        for stix_object in content['objects']:
            if stix_object['type'] in ('grouping', 'report'):
                stix_object['labels'].append(label)
        return dict_to_stix2(content, allow_custom=True)

    def _check_cluster_tag_on_the_event_too(
            self, bundle, tag_name: str, kept: bool = True):
        """The Report or Grouping labelled with the tag of the cluster the
        records hold: the event holds that cluster as well, tagged once, and
        every record keeps its own."""
        [record_cluster, *_] = self._check_cluster_tag(
            self._with_event_label(bundle, tag_name), tag_name, kept=kept
        )
        event = self.parser.misp_event
        self.assertEqual(
            [tag.name for tag in event.tags].count(tag_name), 1
        )
        [galaxy] = event.galaxies
        [cluster] = galaxy.clusters
        self.assertEqual(cluster.uuid, record_cluster.uuid)
        self.assertEqual(cluster.get('tag_name'), tag_name if kept else None)

    def _check_cluster_tag_on_the_event_too_as_tags(
            self, bundle, tag_name: str):
        """Imported as tags, the label is the event's tag already."""
        self._check_cluster_tag_as_tags(
            self._with_event_label(bundle, tag_name), tag_name
        )
        self.assertEqual(
            [tag.name for tag in self.parser.misp_event.tags].count(tag_name),
            1
        )

    def _check_event_label_naming_no_cluster(
            self, bundle, label: str, tag_name: str,
            event_tag: Optional[str] = None):
        """A Report or Grouping label naming no cluster of the bundle stays
        a plain event tag, and attaches no cluster to the event. The tag is
        `event_tag` when given: a label of a Legacy STIX Galaxy type names
        the STIX Galaxy type instead."""
        if event_tag is None:
            event_tag = label
        self._check_cluster_tag(self._with_event_label(bundle, label), tag_name)
        event = self.parser.misp_event
        event_tags = [tag.name for tag in event.tags]
        self.assertEqual(
            [tag for tag in event_tags if tag in (label, event_tag)],
            [event_tag]
        )
        self.assertNotIn(tag_name, event_tags)
        self.assertEqual(event.galaxies, [])

    def _export_and_import(
            self, export_class, event: dict,
            galaxies_as_tags: bool = False) -> tuple:
        """The event as the export takes it, and as the import makes it back
        from the bundle the export writes."""
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        export_parser = export_class()
        export_parser.parse_misp_event(misp_event)
        self.parser.load_stix_bundle(export_parser.bundle)
        self.parser.parse_stix_bundle(galaxies_as_tags=galaxies_as_tags)
        return misp_event, self.parser.misp_event

    def _round_trip_cluster_tag_names_by_uuid(
            self, export_class, galaxies_as_tags: bool = False) -> tuple:
        """A tag MISP stored for a cluster by its uuid comes back on the
        event and the records.

        :return: the cluster, the imported event and its records
        """
        from .test_events import get_event_with_cluster_tag_names_by_uuid
        event, imported = self._export_and_import(
            export_class, get_event_with_cluster_tag_names_by_uuid(),
            galaxies_as_tags=galaxies_as_tags
        )
        [cluster] = event.galaxies[0].clusters
        [attribute] = imported.attributes
        [misp_object] = imported.objects
        records = (attribute, *misp_object.attributes)
        for record in records:
            self.assertEqual(
                self._cluster_tag_names(record), {cluster.tag_name}
            )
        self.assertIn(cluster.tag_name, [tag.name for tag in imported.tags])
        return cluster, imported, records

    def _check_cluster_tag_round_trip(self, export_class):
        """The event and the records each hold the cluster again, and the
        next export carries its tag again, once."""
        cluster, imported, records = (
            self._round_trip_cluster_tag_names_by_uuid(export_class)
        )
        for record in (imported, *records):
            self.assertEqual(
                [record_cluster.uuid for galaxy in record.galaxies
                 for record_cluster in galaxy.clusters],
                [cluster.uuid]
            )
        export_parser = export_class()
        export_parser.parse_misp_event(imported)
        cluster_objects = [
            stix_object for stix_object in export_parser.bundle.objects
            if stix_object['id'].endswith(cluster.uuid)
        ]
        self.assertEqual(len(cluster_objects), 1)
        self.assertEqual(
            [
                label for label in cluster_objects[0]['labels']
                if label.startswith('misp-galaxy:')
            ],
            [cluster.tag_name]
        )

    def _check_cluster_tag_round_trip_as_tags(self, export_class):
        """Imported as tags, the event and the records hold no galaxy."""
        _, imported, records = self._round_trip_cluster_tag_names_by_uuid(
            export_class, galaxies_as_tags=True
        )
        for record in (imported, *records):
            self.assertEqual(record.galaxies, [])

    def _check_legacy_cluster_tag_round_trip(
            self, export_class, galaxies_as_tags: bool = False):
        """A cluster of a Legacy STIX Galaxy the event and the records hold:
        the event's tag of it, which the export writes as a Report or
        Grouping label, names it under the STIX Galaxy type, as the records'
        tags do, and the event holds the cluster again."""
        from .test_events import (
            get_event_with_legacy_cluster_tag_names_by_uuid)
        event, imported = self._export_and_import(
            export_class, get_event_with_legacy_cluster_tag_names_by_uuid(),
            galaxies_as_tags=galaxies_as_tags
        )
        [cluster] = event.galaxies[0].clusters
        [attribute] = imported.attributes
        [misp_object] = imported.objects
        for record in (imported, attribute, *misp_object.attributes):
            self.assertEqual(
                {
                    tag.name for tag in record.tags
                    if tag.name.startswith('misp-galaxy:stix-')
                },
                {f'misp-galaxy:stix-malware="{cluster.uuid}"'}
            )
            self.assertEqual(
                [
                    record_cluster.uuid for galaxy in record.galaxies
                    for record_cluster in galaxy.clusters
                ],
                [] if galaxies_as_tags else [cluster.uuid]
            )

    def _check_record_cluster_tagged_as_the_producer(self, export_class):
        """A cluster an attribute alone holds stays off the event, though
        the import tags the event with its producer as the cluster is
        tagged."""
        from .test_events import (
            get_event_with_a_producer_cluster_on_an_attribute)
        _, imported = self._export_and_import(
            export_class, get_event_with_a_producer_cluster_on_an_attribute()
        )
        tag_name = 'misp-galaxy:producer="MISP-Project"'
        self.assertIn(tag_name, [tag.name for tag in imported.tags])
        [attribute] = imported.attributes
        self.assertEqual(self._cluster_tag_names(attribute), {tag_name})
        self.assertEqual(
            [galaxy.type for galaxy in attribute.galaxies], ['producer']
        )
        self.assertEqual(imported.galaxies, [])

    def _check_cluster_tag_as_tags(self, bundle, tag_name: str):
        """Every record the cluster is attached to is tagged `tag_name`, and
        given no galaxy."""
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(galaxies_as_tags=True)
        event = self.parser.misp_event
        [attribute] = event.attributes
        [misp_object] = event.objects
        for record in (attribute, *misp_object.attributes):
            self.assertEqual(self._cluster_tag_names(record), {tag_name})
            self.assertEqual(record.galaxies, [])
        self.assertEqual(event.galaxies, [])

    ################################################################################
    #             OBJECT TEMPLATE RELATION RESTORATION CHECKING FUNCTIONS          #
    ################################################################################

    # Tables of an observable the object references beside its own carrier,
    # whose properties are not named after the relation they restore: a parent
    # process carries `x_misp_guid` for `parent-guid`, so no template is their
    # inverse and the import never resolves them against one.
    _REFERENCED_OBSERVABLE_TABLES = ('parent_process_object_mapping',)
    # Tables named after something other than the MISP object template.
    _TABLE_TEMPLATE_NAMES = {'location': 'geolocation'}
    # The static entries allowed to say what the template no longer does: a
    # relation a template dropped, kept so the bundles exported while it was
    # there keep importing. Any other disagreement fails.
    _RELATIONS_THE_TEMPLATE_DROPPED = {('lnk', 'x_misp_lnk_icon_text')}

    def _check_every_template_relation_folds_back(self):
        # The template is the complete inverse of the name fold: every
        # relation of every template pymisp ships comes back, original
        # spelling and template type, from the custom property name the export
        # gives it. The count is taken from the templates, not hard-coded.
        relations = 0
        for name, attributes in _shipped_object_templates():
            restored = _template_custom_properties(name)
            for relation, attribute in attributes.items():
                self.assertEqual(
                    restored.get(_custom_property_name(relation)),
                    {
                        'type': attribute['misp-attribute'],
                        'object_relation': relation
                    },
                    f'{name}: {relation}'
                )
                relations += 1
            self.assertEqual(len(restored), len(attributes), name)
        self.assertGreater(relations, 0)

    def _check_no_template_folds_two_relations_to_one_name(self):
        # Two relations of one template folding to one name would leave the
        # template unable to tell them apart: none does, and none may.
        for name, attributes in _shipped_object_templates():
            folded = defaultdict(list)
            for relation in attributes:
                folded[_custom_property_name(relation)].append(relation)
            collisions = {
                field: relations for field, relations in folded.items()
                if len(relations) > 1
            }
            self.assertEqual(
                collisions, {},
                f'{name}: relations folding to one custom property name'
            )

    def _check_static_custom_property_entries_agree_with_the_template(self):
        # The template takes precedence over the static tables, so an entry
        # they keep for a custom property has to say what the template says -
        # relation and type - or the two sources drift apart in silence.
        disagreements = set()
        entries = 0
        for class_name, table_name, feature, table in _internal_object_tables():
            if table_name in self._REFERENCED_OBSERVABLE_TABLES:
                continue
            name = self._TABLE_TEMPLATE_NAMES.get(
                feature, feature.replace('_', '-')
            )
            restored = _template_custom_properties(name)
            for field, entry in table.items():
                if not field.startswith('x_misp_'):
                    continue
                entries += 1
                expected = restored.get(
                    _custom_property_name(_custom_property_relation(field))
                )
                if expected is None:
                    disagreements.add((name, field))
                    continue
                self.assertEqual(
                    (entry.get('type'), entry.get('object_relation')),
                    (expected['type'], expected['object_relation']),
                    f'{class_name}.{table_name}: {field}'
                )
        self.assertGreater(entries, 0)
        self.assertEqual(disagreements, self._RELATIONS_THE_TEMPLATE_DROPPED)

    def _round_trip_empty_event(self, export_parser_class):
        # An event the export finds nothing to write in is written with a note
        # saying so, published or not: the note holds no MISP content, and the
        # event comes back as empty as it went, with no message
        from .test_events import get_base_event, get_published_event
        for fixture in (get_base_event, get_published_event):
            with self.subTest(fixture=fixture.__name__):
                event = fixture()['Event']
                export_parser = export_parser_class()
                export_parser.parse_misp_event(event)
                self.parser = InternalSTIX2toMISPParser()
                self.parser.load_stix_bundle(export_parser.bundle)
                self.parser.parse_stix_bundle()
                misp_event = self.parser.misp_event
                self.assertEqual(misp_event.uuid, event['uuid'])
                self.assertEqual(misp_event.info, event['info'])
                self.assertEqual(
                    (misp_event.attributes, misp_event.objects,
                     misp_event.event_reports),
                    ([], [], [])
                )
                self.assertEqual(self.parser.warnings, {})
                self.assertEqual(self.parser.errors, {})

    def _check_reused_parser_does_not_leak_indicator_references(
            self, export_parser_class):
        # An updated event imported on the parser that imported it before
        # comes back with the `to_ids` flags of its own bundle: the indicator
        # map, keyed on the record uuids both bundles share, is built per
        # bundle, so an attribute switched to `to_ids` False is not matched
        # against the Indicator the previous bundle wrote for it.
        # The ip-src stays an Observed Data in both bundles: the first one
        # needs one next to its Indicator to build the map at all, and the
        # second one must hold no Indicator, the case where the previous map
        # used to stay
        from .test_events import get_event_with_ip_attributes
        bundles = []
        for ip_dst_to_ids in (True, False):
            event = get_event_with_ip_attributes()['Event']
            ip_src, ip_dst = event['Attribute']
            ip_src['to_ids'] = False
            ip_dst['to_ids'] = ip_dst_to_ids
            export_parser = export_parser_class()
            export_parser.parse_misp_event(event)
            bundles.append((export_parser.bundle, ip_dst_to_ids))
        self.parser = InternalSTIX2toMISPParser()
        for bundle, ip_dst_to_ids in bundles:
            self.parser.load_stix_bundle(bundle)
            self.parser.parse_stix_bundle()
            self.assertEqual(
                {
                    (attribute.type, attribute.value, attribute.to_ids)
                    for attribute in self.parser.misp_event.attributes
                },
                {
                    ('ip-src', '1.2.3.4', False),
                    ('ip-dst', '5.6.7.8', ip_dst_to_ids)
                }
            )

    def _round_trip_escaped_pattern_values(self, export_parser_class):
        # A value holding a quote or a backslash, and in a registry key
        # pattern a `%`, comes back from its pattern as MISP gave it, not with
        # the escapes the pattern writes it with, a quote ending it included,
        # and whole when it holds a ` = `; a `\%` outside a registry key
        # pattern is no escape and stays
        from .test_events import (
            get_event_with_filename_attribute, get_event_with_mutex_object,
            get_event_with_regkey_value_attribute)
        attributes = (
            (get_event_with_filename_attribute, "'C:\\%TEMP%\\it's.exe'"),
            (get_event_with_regkey_value_attribute,
             "HKLM\\Software\\it's = 1|%DATA%\\1234567890")
        )
        for fixture, value in attributes:
            with self.subTest(fixture=fixture.__name__):
                event = fixture()
                event['Event']['Attribute'][0]['value'] = value
                export_parser = export_parser_class()
                export_parser.parse_misp_event(event['Event'])
                self.parser = InternalSTIX2toMISPParser()
                self.parser.load_stix_bundle(
                    self._indicator_only_bundle(export_parser.bundle)
                )
                self.parser.parse_stix_bundle()
                self.assertEqual(
                    [attribute.value
                     for attribute in self.parser.misp_event.attributes],
                    [value]
                )
                self.assertEqual(self.parser.warnings, {})
                self.assertEqual(self.parser.errors, {})
        with self.subTest(fixture='get_event_with_mutex_object'):
            event = get_event_with_mutex_object()
            event['Event']['Object'][0]['Attribute'][0]['value'] = (
                "'Global\\it's = 1'"
            )
            attributes = self._round_trip_object_attributes(
                export_parser_class(), event, to_ids=True, pattern_path=True
            )
            self.assertIn(('text', 'name', "'Global\\it's = 1'"), attributes)
            self.assertEqual(self.parser.warnings, {})
            self.assertEqual(self.parser.errors, {})

    def _check_and_in_a_pattern_value(self, bundle, value: str):
        # An ` AND ` inside a compared value splits nothing: the Indicator
        # comparing `value` with ` AND more` after it imports as it does
        # without, that one value aside, which is kept whole
        content = json.loads(bundle.serialize())
        indicator, = (
            stix_object for stix_object in content['objects']
            if f"'{value}'" in stix_object.get('pattern', '')
        )
        self.assertEqual(indicator['pattern'].count(f"'{value}'"), 1)
        indicator['pattern'] = indicator['pattern'].replace(
            f"'{value}'", f"'{value} AND more'"
        )
        expected = self._imported_attributes(type(self.parser)(), bundle)
        imported = self._imported_attributes(
            self.parser, dict_to_stix2(content, allow_custom=True)
        )
        self.assertEqual(
            len([text for *_, text in imported if ' AND more' in text]), 1
        )
        self.assertEqual(
            [
                (*feature, text.replace(' AND more', ''))
                for *feature, text in imported
            ],
            expected
        )

    def _imported_attributes(self, parser, bundle) -> list:
        # Each attribute the bundle imports as, on its own or in its MISP
        # object, with no error
        parser.load_stix_bundle(bundle)
        parser.parse_stix_bundle()
        self.assertEqual(parser.errors, {})
        event = parser.misp_event
        return [
            ('', attribute.type, '', str(attribute.value))
            for attribute in event.attributes
        ] + [
            (misp_object.name, attribute.type, attribute.object_relation,
             str(attribute.value))
            for misp_object in event.objects
            for attribute in misp_object.attributes
        ]

    def _round_trip_non_pattern_values(self, export_parser_class):
        # A value holding a quote or a backslash comes back as MISP gave it
        # from every property that is no pattern, native or custom. Only the
        # value is checked: the import names some properties with another
        # relation, a vulnerability's summary coming back as its description.
        # A `to_ids` record's Observed Data says the value its pattern
        # compares, so the merge of the two stays quiet
        value = "it's c:\\tmp"
        for fixture, name, relations in self._NON_PATTERN_RELATIONS:
            for relation in relations:
                for to_ids in (False, True):
                    with self.subTest(name=name, relation=relation,
                                      to_ids=to_ids):
                        event = spell_non_pattern_value(
                            fixture(), name, relation, value, to_ids
                        )
                        attributes = self._round_trip_object_attributes(
                            export_parser_class(), event, to_ids=to_ids,
                            name=name
                        )
                        self.assertIn(
                            value, {imported for *_, imported in attributes}
                        )
                        self.assertEqual(self.parser.warnings, {})
                        self.assertEqual(self.parser.errors, {})

    def _round_trip_custom_attribute_values(self, export_parser_class):
        # An attribute written as a custom object comes back with its value
        # as MISP gave it: the custom object carries the value itself, so a
        # doubled backslash, as a UNC path starts with, is no escape
        from .test_events import get_event_with_stix2_custom_attributes
        event = get_event_with_stix2_custom_attributes()['Event']
        user_agent = next(
            attribute for attribute in event['Attribute']
            if attribute['type'] == 'user-agent'
        )
        user_agent['value'] = "\\\\server\\share\\it's"
        export_parser = export_parser_class()
        export_parser.parse_misp_event(event)
        self.parser = InternalSTIX2toMISPParser()
        self.parser.load_stix_bundle(export_parser.bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(
            [(attribute.type, attribute.value)
             for attribute in self.parser.misp_event.attributes],
            [(attribute['type'], attribute['value'])
             for attribute in event['Attribute']]
        )
        self.assertEqual(self.parser.warnings, {})
        self.assertEqual(self.parser.errors, {})

    def _round_trip_netflow_icmp_type(self, export_parser_class):
        # A netflow object's ICMP type comes back from the custom property of
        # its network traffic or from its pattern alone, nothing else of the
        # object moving: its own protocol comes back next to the TCP flags,
        # whichever protocol it names
        from .test_events import get_event_with_netflow_object
        modes = ((False, False), (True, False), (True, True))
        for protocol in ('IP', 'ICMP', 'TCP'):
            for to_ids, pattern_path in modes:
                with self.subTest(protocol=protocol, to_ids=to_ids,
                                  pattern_path=pattern_path):
                    event = get_event_with_netflow_object()
                    misp_object = event['Event']['Object'][0]
                    for attribute in misp_object['Attribute']:
                        attribute['to_ids'] = to_ids
                        if attribute['object_relation'] == 'protocol':
                            attribute['value'] = protocol
                    base = self._round_trip_misp_object(
                        export_parser_class, event, misp_object, pattern_path
                    )
                    self.assertIn(('text', 'protocol', protocol), base)
                    misp_object['Attribute'].append(
                        {'type': 'text', 'object_relation': 'icmp-type',
                         'value': '08', 'to_ids': to_ids}
                    )
                    self.assertEqual(
                        self._round_trip_misp_object(
                            export_parser_class, event, misp_object,
                            pattern_path
                        ),
                        base | {('text', 'icmp-type', '08')}
                    )
                    self.assertEqual(self.parser.warnings, {})
                    self.assertEqual(self.parser.errors, {})

    def _round_trip_stix2_pattern_object(
            self, export_parser_class, written_version=None):
        # A stix2-pattern object comes back from its Indicator: the pattern,
        # the description as its comment, the first version spelled as the
        # template's defaults are, though the export writes the number alone,
        # and every further version as written, each attribute uuid derived
        # from the Indicator, with no message. An object with no version comes
        # back with the one the export writes on every Indicator, if any
        from .test_events import get_event_with_stix2_pattern_object
        version = ('text', 'version', 'stix 2.1')
        base = {
            ('stix2-pattern', 'stix2-pattern',
             "[network-traffic:dst_port = '443' AND "
             "network-traffic:dst_ref.value = '8.8.8.8']"),
            ('comment', 'comment', 'HTTPS traffic to the Google public DNS')
        }
        for further in ((), ('stix 2.0',)):
            with self.subTest(further_versions=further):
                event = get_event_with_stix2_pattern_object()
                misp_object = event['Event']['Object'][0]
                append_further_values(misp_object, 'version', further, False)
                self.assertEqual(
                    self._round_trip_stix2_pattern_attributes(
                        export_parser_class, event, misp_object
                    ),
                    base | {version} | {
                        ('text', 'version', value) for value in further
                    }
                )
        with self.subTest(version=None):
            event = get_event_with_stix2_pattern_object()
            misp_object = event['Event']['Object'][0]
            misp_object['Attribute'] = [
                attribute for attribute in misp_object['Attribute']
                if attribute['object_relation'] != 'version'
            ]
            written = set()
            if written_version is not None:
                written.add(('text', 'version', f'stix {written_version}'))
            self.assertEqual(
                self._round_trip_stix2_pattern_attributes(
                    export_parser_class, event, misp_object
                ),
                base | written
            )

    def _round_trip_stix2_pattern_attributes(
            self, export_parser_class, event: dict, misp_object: dict) -> set:
        attributes = self._round_trip_misp_object(
            export_parser_class, event, misp_object, pattern_path=False
        )
        self.assertEqual(self.parser.warnings, {})
        self.assertEqual(self.parser.errors, {})
        imported, = self.parser.misp_event.objects
        self.assertEqual(imported.uuid, misp_object['uuid'])
        for attribute in imported.attributes:
            self._check_object_attribute_uuid(
                attribute, f"indicator--{misp_object['uuid']}"
            )
        return attributes

    def _round_trip_pe_from_pattern(self, export_parser_class):
        # A pe read from its pattern alone comes back with every section the
        # pattern holds, none or more than ten, and with every value the pe
        # or a section repeats a relation with, whether a file carries the pe
        # or not
        from .test_events import (
            get_event_with_file_and_pe_objects, get_event_with_pe_objects)
        names = ('.rsrc', *(f'.s{index}' for index in range(1, 12)))
        for fixture in (get_event_with_file_and_pe_objects,
                        get_event_with_pe_objects):
            for count in (0, len(names)):
                with self.subTest(fixture=fixture.__name__, sections=count):
                    event = self._with_pe_sections(fixture(), names[:count])
                    _, sections = self._pe_imphashes_and_section_names(
                        export_parser_class, event
                    )
                    self.assertEqual(
                        sections, [(name,) for name in sorted(names[:count])]
                    )
            with self.subTest(fixture=fixture.__name__, repeated=True):
                event = fixture()
                pe, section = (
                    next(
                        misp_object
                        for misp_object in event['Event']['Object']
                        if misp_object['name'] == name
                    ) for name in ('pe', 'pe-section')
                )
                further = ('b2a5abfeef9e36964281a31e17b57c97',
                           'c3a5abfeef9e36964281a31e17b57c97')
                append_further_values(pe, 'imphash', further, True)
                append_further_values(section, 'name', ('.text', '.data'), True)
                imphashes, sections = self._pe_imphashes_and_section_names(
                    export_parser_class, event
                )
                self.assertEqual(
                    imphashes, {'23ea835ab4b9017c74dfb023d2301c99', *further}
                )
                self.assertEqual(sections, [('.data', '.rsrc', '.text')])

    @staticmethod
    def _with_pe_sections(event: dict, names: tuple) -> dict:
        # The event's pe with one section per name, each a copy of the
        # event's section holding that name
        objects = event['Event']['Object']
        pe = next(
            misp_object for misp_object in objects
            if misp_object['name'] == 'pe'
        )
        section = next(
            misp_object for misp_object in objects
            if misp_object['name'] == 'pe-section'
        )
        reference = pe['ObjectReference'][0]
        sections, references = [], []
        for name in names:
            section_uuid = str(uuid5(UUID(section['uuid']), name))
            attributes = []
            for attribute in section['Attribute']:
                attribute = {
                    key: value for key, value in attribute.items()
                    if key != 'uuid'
                }
                if attribute['object_relation'] == 'name':
                    attribute['value'] = name
                attributes.append(attribute)
            sections.append(
                {**section, 'uuid': section_uuid, 'Attribute': attributes}
            )
            references.append(
                {
                    **reference, 'uuid': str(uuid5(UUID(reference['uuid']), name)),
                    'referenced_uuid': section_uuid,
                    'Object': {**reference['Object'], 'uuid': section_uuid}
                }
            )
        pe['ObjectReference'] = references
        event['Event']['Object'] = [
            misp_object for misp_object in objects
            if misp_object['name'] != 'pe-section'
        ] + sections
        return event

    def _pe_imphashes_and_section_names(
            self, export_parser_class, event: dict) -> tuple:
        # The imphash values of the pe an event's Indicator alone gives back,
        # and the sorted name values of each of its sections, checked to be
        # the sections the pe includes, with no message
        for misp_object in event['Event']['Object']:
            for attribute in misp_object['Attribute']:
                attribute['to_ids'] = True
        export_parser = export_parser_class()
        export_parser.parse_misp_event(event['Event'])
        self.parser = InternalSTIX2toMISPParser()
        self.parser.load_stix_bundle(
            self._indicator_only_bundle(export_parser.bundle)
        )
        self.parser.parse_stix_bundle()
        self.assertEqual(self.parser.warnings, {})
        self.assertEqual(self.parser.errors, {})
        objects = self.parser.misp_event.objects
        pe = next(misp_object for misp_object in objects if misp_object.name == 'pe')
        sections = [
            misp_object for misp_object in objects
            if misp_object.name == 'pe-section'
        ]
        self.assertEqual(
            {reference.referenced_uuid for reference in pe.references},
            {section.uuid for section in sections}
        )
        return (
            {attribute.value
             for attribute in pe.get_attributes_by_relation('imphash')},
            sorted(
                tuple(
                    sorted(
                        attribute.value for attribute
                        in section.get_attributes_by_relation('name')
                    )
                )
                for section in sections
            )
        )

    def _round_trip_object_attributes(
            self, export_parser, event: dict, to_ids: bool = False,
            pattern_path: bool = False, name=None) -> set:
        # One MISP object through the export and back, `to_ids` set the same
        # way on every attribute, into a fresh parser so the diagnostics are
        # this round trip's own. A `to_ids` object exports to an Observed
        # Data and an Indicator the import merges into one record, reading
        # the Observed Data only: `pattern_path` drops the Observed Data and
        # its observables so the Indicator alone is left to parse.
        for attribute in event['Event']['Object'][0]['Attribute']:
            attribute['to_ids'] = to_ids
        export_parser.parse_misp_event(event['Event'])
        bundle = export_parser.bundle
        if pattern_path:
            bundle = self._indicator_only_bundle(bundle)
        self.parser = InternalSTIX2toMISPParser()
        return self._import_object_attributes(bundle, name=name)

    def _round_trip_non_canonical_numbers(self, export_parser_class):
        # A number a native STIX integer or float property would rewrite or
        # refuse is exported verbatim as a custom property, or with the whole
        # record as the custom one, and read back as MISP spelled it, both
        # halves of a `to_ids` record agreeing on it
        from .test_events import (
            get_event_with_asn_object, get_event_with_file_and_pe_objects,
            get_event_with_file_object, get_event_with_geolocation_object,
            get_event_with_hashlookup_object,
            get_event_with_ip_port_object, get_event_with_lnk_object,
            get_event_with_netflow_object,
            get_event_with_network_connection_object,
            get_event_with_network_socket_object,
            get_event_with_port_and_as_attributes,
            get_event_with_process_object, get_event_with_user_account_object,
            get_event_with_x509_object)
        text = ('0x1f', '+5', '1_000', '007', '٣')
        validated = ('007', '٣')
        floats = ('nan', 'inf', '1e400', '1_000', '٣')
        ports = (('port', 'src-port'), ('port', 'dst-port'))
        cases = (
            (get_event_with_process_object, 'process', text,
             (('text', 'pid'), ('text', 'parent-pid'), ('text', 'child-pid')),
             ()),
            (get_event_with_user_account_object, 'user-account', text,
             (('text', 'group-id'),), ()),
            (get_event_with_x509_object, 'x509', text,
             (('text', 'pubkey-info-exponent'),), ()),
            (get_event_with_file_object, 'file', validated,
             (('size-in-bytes', 'size-in-bytes'),), ()),
            (get_event_with_lnk_object, 'lnk', validated,
             (('size-in-bytes', 'size-in-bytes'),), ()),
            (get_event_with_hashlookup_object, 'hashlookup', validated,
             (('size-in-bytes', 'FileSize'),), ()),
            (get_event_with_file_and_pe_objects, 'pe', validated,
             (('text', 'entrypoint-address'), ('counter', 'number-sections')),
             ()),
            (get_event_with_file_and_pe_objects, 'pe-section', validated,
             (('size-in-bytes', 'size-in-bytes'),), ()),
            (get_event_with_file_and_pe_objects, 'pe-section', floats,
             (('float', 'entropy'),), ()),
            (get_event_with_geolocation_object, 'geolocation', floats,
             (('float', 'latitude'),), ()),
            (get_event_with_geolocation_object, 'geolocation', floats,
             (('float', 'accuracy-radius'),), ()),
            (get_event_with_network_connection_object, 'network-connection',
             validated, ports, ()),
            (get_event_with_network_socket_object, 'network-socket',
             validated, ports, ()),
            (get_event_with_ip_port_object, 'ip-port', validated, ports,
             (('port', 'src-port'),)),
            (get_event_with_netflow_object, 'netflow', validated,
             (*ports, ('size-in-bytes', 'byte-count'),
              ('counter', 'packet-count'), ('AS', 'src-as'), ('AS', 'dst-as')),
             (('size-in-bytes', 'byte-count'), ('counter', 'packet-count'))),
            (get_event_with_asn_object, 'asn', validated, (('AS', 'asn'),), ())
        )
        for to_ids in (False, True):
            for fixture, name, values, relations, extra in cases:
                for value in values:
                    with self.subTest(name=name, value=value, to_ids=to_ids):
                        event = fixture()
                        misp_object = next(
                            misp_object
                            for misp_object in event['Event']['Object']
                            if misp_object['name'] == name
                        )
                        misp_object['Attribute'].extend(
                            {'type': attribute_type,
                             'object_relation': relation, 'value': '1'}
                            for attribute_type, relation in extra
                        )
                        for attribute in misp_object['Attribute']:
                            if (attribute['type'], attribute['object_relation']) in relations:
                                attribute['value'] = value
                        attributes = self._round_trip_object_attributes(
                            export_parser_class(), event, to_ids=to_ids,
                            name=name
                        )
                        for attribute_type, relation in relations:
                            self.assertIn(
                                (attribute_type, relation, value), attributes
                            )
                        self.assertEqual(self.parser.warnings, {})
                        self.assertEqual(self.parser.errors, {})
            for value in text:
                with self.subTest(name='parent-guid', value=value, to_ids=to_ids):
                    event = get_event_with_process_object()
                    misp_object = event['Event']['Object'][0]
                    misp_object['Attribute'] = [
                        attribute for attribute in misp_object['Attribute']
                        if attribute['object_relation'] != 'parent-image'
                    ]
                    misp_object['Attribute'].append(
                        {'type': 'text', 'object_relation': 'parent-guid',
                         'value': 'guid-1'}
                    )
                    for attribute in misp_object['Attribute']:
                        if attribute['object_relation'] == 'parent-pid':
                            attribute['value'] = value
                    attributes = self._round_trip_object_attributes(
                        export_parser_class(), event, to_ids=to_ids
                    )
                    self.assertIn(('text', 'parent-pid', value), attributes)
                    self.assertIn(('text', 'parent-guid', 'guid-1'), attributes)
                    self.assertEqual(self.parser.warnings, {})
                    self.assertEqual(self.parser.errors, {})
            with self.subTest(name='x509 exponent only', to_ids=to_ids):
                event = get_event_with_x509_object()
                misp_object = event['Event']['Object'][0]
                misp_object['Attribute'] = [
                    attribute for attribute in misp_object['Attribute']
                    if attribute['object_relation'] == 'pubkey-info-exponent'
                ]
                misp_object['Attribute'][0]['value'] = '0x1f'
                attributes = self._round_trip_object_attributes(
                    export_parser_class(), event, to_ids=to_ids
                )
                self.assertEqual(
                    attributes, {('text', 'pubkey-info-exponent', '0x1f')}
                )
                self.assertEqual(self.parser.warnings, {})
                self.assertEqual(self.parser.errors, {})
            for value in validated:
                with self.subTest(name='attributes', value=value, to_ids=to_ids):
                    event = get_event_with_port_and_as_attributes()
                    spellings = {
                        'ip-src|port': f'1.2.3.4|{value}',
                        'ip-dst|port': f'5.6.7.8|{value}',
                        'AS': value, 'hostname|port': f'circl.lu|{value}'
                    }
                    for attribute in event['Event']['Attribute']:
                        attribute.update(
                            {'value': spellings[attribute['type']],
                             'to_ids': to_ids}
                        )
                    export_parser = export_parser_class()
                    export_parser.parse_misp_event(event['Event'])
                    self.parser = InternalSTIX2toMISPParser()
                    self.parser.load_stix_bundle(export_parser.bundle)
                    self.parser.parse_stix_bundle()
                    self.assertEqual(
                        {(attribute.type, attribute.value)
                         for attribute in self.parser.misp_event.attributes},
                        set(spellings.items())
                    )
                    self.assertEqual(self.parser.warnings, {})
                    self.assertEqual(self.parser.errors, {})

    def _round_trip_repeated_single_value_relations(self, export_parser_class):
        # A relation the export writes one value of natively comes back with
        # every value its MISP object repeats it with, read from the record or
        # its observable, and from its pattern alone, nothing else of the
        # object moving and no message added
        modes = ((False, False), (True, False), (True, True))
        for fixture, name, relation, values in self._REPEATED_RELATIONS:
            if not isinstance(values, tuple):
                values = (values,)
            for to_ids, pattern_path in modes:
                with self.subTest(name=name, relation=relation, to_ids=to_ids,
                                  pattern_path=pattern_path):
                    event = fixture()
                    misp_object = next(
                        misp_object for misp_object in event['Event']['Object']
                        if misp_object['name'] == name
                    )
                    for attribute in misp_object['Attribute']:
                        attribute['to_ids'] = to_ids
                    base = self._round_trip_misp_object(
                        export_parser_class, event, misp_object, pattern_path
                    )
                    if base is None:
                        continue
                    messages = (self.parser.warnings, self.parser.errors)
                    further = set()
                    for attribute in append_further_values(
                            misp_object, relation, values, to_ids):
                        loaded = MISPAttribute()
                        loaded.from_dict(**attribute)
                        further.add(
                            (loaded.type, relation, str(loaded.value))
                        )
                    self.assertEqual(
                        self._round_trip_misp_object(
                            export_parser_class, event, misp_object,
                            pattern_path
                        ),
                        base | further
                    )
                    self.assertEqual(
                        (self.parser.warnings, self.parser.errors), messages
                    )

    def _round_trip_misp_object(
            self, export_parser_class, event: dict, misp_object: dict,
            pattern_path: bool) -> set | None:
        # The attributes of one MISP object through the export and back -
        # found by its uuid, or when the import derives the uuid, of every
        # object holding its name - or None when the pattern path has no
        # indicator of the object to read
        export_parser = export_parser_class()
        export_parser.parse_misp_event(event['Event'])
        bundle = export_parser.bundle
        if pattern_path:
            indicator_id = f"indicator--{misp_object['uuid']}"
            if all(stix_object.id != indicator_id
                   for stix_object in export_parser.stix_objects):
                return None
            bundle = self._indicator_only_bundle(bundle)
        self.parser = InternalSTIX2toMISPParser()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        imported = [
            imported for imported in self.parser.misp_event.objects
            if imported.uuid == misp_object['uuid']
        ] or [
            imported for imported in self.parser.misp_event.objects
            if imported.name == misp_object['name']
        ]
        self.assertTrue(imported)
        return {
            (attribute.type, attribute.object_relation, str(attribute.value))
            for misp_object in imported for attribute in misp_object.attributes
        }

    @staticmethod
    def _indicator_only_bundle(bundle):
        kept = [
            stix_object for stix_object in bundle.objects
            if stix_object.type in ('identity', 'report', 'grouping', 'indicator')
        ]
        kept_ids = {stix_object.id for stix_object in kept}
        return type(bundle)(
            *(
                stix_object.new_version(
                    object_refs=[
                        object_ref for object_ref in stix_object.object_refs
                        if object_ref in kept_ids
                    ]
                )
                if stix_object.type in ('report', 'grouping') else stix_object
                for stix_object in kept
            ),
            allow_custom=True
        )

    ################################################################################
    #                      MISP ATTRIBUTES CHECKING FUNCTIONS                      #
    ################################################################################

    def _check_campaign_name_attribute(self, attribute, campaign):
        self.assertEqual(attribute.uuid, campaign.id.split('--')[1])
        self.assertEqual(attribute.type, 'campaign-name')
        self._assert_multiple_equal(
            attribute.timestamp, campaign.created, campaign.modified
        )
        self._check_attribute_labels(attribute, campaign.labels)
        self.assertEqual(attribute.value, campaign.name)

    def _check_custom_attribute(self, attribute, custom_attribute):
        self.assertEqual(attribute.uuid, custom_attribute['id'].split('--')[1])
        for feature in ('type', 'category', 'value'):
            self.assertEqual(
                getattr(attribute, feature),
                self._misp_type_value(custom_attribute, f'x_misp_{feature}')
            )
        for feature in ('comment', 'to_ids'):
            value = self._misp_type_value(custom_attribute, f'x_misp_{feature}')
            if value is not None:
                self.assertEqual(getattr(attribute, feature), value)
        self.assertEqual(
            attribute.timestamp,
            self._stix_timestamp(custom_attribute['modified'])
        )

    def _check_indicator_attribute(self, attribute, indicator):
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self._assert_multiple_equal(
            attribute.timestamp, indicator.created, indicator.modified
        )
        self._check_attribute_labels(attribute, indicator.labels)
        return indicator.pattern

    def _check_vulnerability_attribute(self, attribute, vulnerability):
        self.assertEqual(attribute.uuid, vulnerability.id.split('--')[1])
        self.assertEqual(attribute.type, vulnerability.type)
        self._assert_multiple_equal(
            attribute.timestamp, vulnerability.created, vulnerability.modified
        )
        self._check_attribute_labels(attribute, vulnerability.labels)
        self._assert_multiple_equal(
            attribute.value, vulnerability.name,
            vulnerability.external_references[0].external_id
        )

    ################################################################################
    #                        MISP EVENTS CHECKING FUNCTIONS                        #
    ################################################################################

    def _check_events_from_bundle_with_multiple_reports(self, *bundle_objects):
        (report1, od1, od2, indicator1, report2, indicator2,
         indicator3, malware, relation1, relation2) = bundle_objects
        self.assertEqual(len(self.parser.misp_events), 2)
        event1, event2 = self.parser.misp_events
        self.assertEqual(event1.uuid, report1.id.split('--')[1])
        self.assertEqual(len(event1.objects), 1)
        self.assertEqual(len(event1.attributes), 1)
        object1 = event1.objects[0]
        self.assertEqual(object1.uuid, od1.id.split('--')[1])
        self.assertEqual(len(object1.references), 1)
        reference1 = object1.references[0]
        self._assert_multiple_equal(
            reference1.referenced_uuid, event1.attributes[0].uuid,
            od2.id.split('--')[1], indicator1.id.split('--')[1]
        )
        self.assertEqual(reference1.relationship_type, relation1.relationship_type)
        self._check_generic_malware_galaxy(event1.galaxies[0], malware)
        self.assertEqual(event2.uuid, report2.id.split('--')[1])
        self.assertEqual(len(event2.objects), 1)
        self.assertEqual(len(event2.attributes), 1)
        object2 = event2.objects[0]
        self.assertEqual(object2.uuid, indicator2.id.split('--')[1])
        self.assertEqual(len(object2.references), 1)
        reference2 = object2.references[0]
        self._assert_multiple_equal(
            reference2.referenced_uuid, event2.attributes[0].uuid,
            indicator3.id.split('--')[1]
        )
        self.assertEqual(reference2.relationship_type, relation2.relationship_type)
        self._check_generic_malware_galaxy(event2.galaxies[0], malware)

    def _check_event_from_bundle_with_no_report(self, bundle_objects, bundle_id):
        od1, indicator1, od2, indicator2, indicator3, malware, relation1, relation2 = bundle_objects
        event = self.parser.misp_event
        self.assertEqual(event.uuid, bundle_id.split('--')[1])
        self.assertEqual(len(event.objects), 2)
        self.assertEqual(len(event.attributes), 2)
        object1, object2 = event.objects
        self.assertEqual(object1.uuid, indicator3.id.split('--')[1])
        self._assert_multiple_equal(
            object2.uuid, od1.id.split('--')[1], indicator1.id.split('--')[1]
        )
        self.assertEqual(len(object1.references), 1)
        self.assertEqual(len(object2.references), 1)
        reference1 = object1.references[0]
        self._assert_multiple_equal(
            reference1.referenced_uuid, event.attributes[0].uuid,
            indicator2.id.split('--')[1]
        )
        self.assertEqual(reference1.relationship_type, relation1.relationship_type)
        reference2 = object2.references[0]
        self._assert_multiple_equal(
            reference2.referenced_uuid, event.attributes[1].uuid,
            od2.id.split('--')[1]
        )
        self.assertEqual(reference2.relationship_type, relation2.relationship_type)
        self._check_generic_malware_galaxy(event.galaxies[0], malware)

    def _check_event_from_bundle_with_single_report(self, bundle_objects):
        (report, od1, indicator1, od2, indicator2, indicator3,
         malware, relation1, relation2) = bundle_objects
        event = self.parser.misp_event
        self.assertEqual(event.uuid, report.id.split('--')[1])
        self.assertEqual(len(event.objects), 2)
        self.assertEqual(len(event.attributes), 2)
        object1, object2 = event.objects
        self._assert_multiple_equal(
            object1.uuid, od1.id.split('--')[1], indicator1.id.split('--')[1]
        )
        self.assertEqual(object2.uuid, indicator3.id.split('--')[1])
        self.assertEqual(len(object1.references), 1)
        self.assertEqual(len(object2.references), 1)
        reference1 = object1.references[0]
        self._assert_multiple_equal(
            reference1.referenced_uuid, event.attributes[0].uuid,
            od2.id.split('--')[1]
        )
        self.assertEqual(reference1.relationship_type, relation1.relationship_type)
        reference2 = object2.references[0]
        self._assert_multiple_equal(
            reference2.referenced_uuid, event.attributes[1].uuid,
            indicator2.id.split('--')[1]
        )
        self.assertEqual(reference2.relationship_type, relation2.relationship_type)
        self._check_generic_malware_galaxy(event.galaxies[0], malware)

    def _check_single_event_from_bundle_with_multiple_reports(self, bundle_objects, bundle_id):
        od1, od2, indicator1, indicator2, indicator3, malware, relation1, relation2 = bundle_objects
        event = self.parser.misp_event
        self.assertEqual(event.uuid, bundle_id.split('--')[1])
        self.assertEqual(len(event.objects), 2)
        self.assertEqual(len(event.attributes), 2)
        object1, object2 = event.objects
        self.assertEqual(object1.uuid, od1.id.split('--')[1])
        self.assertEqual(object2.uuid, indicator2.id.split('--')[1])
        self.assertEqual(len(object1.references), 1)
        self.assertEqual(len(object2.references), 1)
        reference1 = object1.references[0]
        self._assert_multiple_equal(
            reference1.referenced_uuid, event.attributes[0].uuid,
            od2.id.split('--')[1], indicator1.id.split('--')[1]
        )
        self.assertEqual(reference1.relationship_type, relation1.relationship_type)
        reference2 = object2.references[0]
        self._assert_multiple_equal(
            reference2.referenced_uuid, event.attributes[1].uuid,
            indicator3.id.split('--')[1]
        )
        self.assertEqual(reference2.relationship_type, relation2.relationship_type)
        self._check_generic_malware_galaxy(event.galaxies[0], malware)

    ################################################################################
    #                       MISP GALAXIES CHECKING FUNCTIONS                       #
    ################################################################################

    def _check_attack_pattern_galaxy(self, galaxy, attack_pattern):
        meta = self._check_galaxy_fields_with_external_id(
            galaxy, attack_pattern, 'mitre-attack-pattern',
            'MITRE ATT&CK Techniques'
        )
        external_id, url = attack_pattern.external_references
        self.assertEqual(meta['external_id'], external_id.external_id)
        self.assertEqual(meta['refs'], [url.url])
        evasion, escalation = attack_pattern.kill_chain_phases
        self.assertEqual(
            meta['kill_chain'],
            [
                f'{evasion.kill_chain_name}:{evasion.phase_name}',
                f'{escalation.kill_chain_name}:{escalation.phase_name}'
            ]
        )

    def _check_course_of_action_galaxy(self, galaxy, course_of_action):
        meta = self._check_galaxy_fields_with_external_id(
            galaxy, course_of_action, 'mitre-course-of-action',
            'MITRE ATT&CK Mitigations'
        )
        external_id, *urls = course_of_action.external_references
        self.assertEqual(meta['external_id'], external_id.external_id)
        for ref, url in zip(meta['refs'], urls):
            self.assertEqual(ref, url.url)

    def _check_custom_galaxy(self, galaxy, custom):
        cluster = galaxy.clusters[0]
        self._assert_multiple_equal(galaxy.type, cluster.type, 'tea-matrix')
        self.assertEqual(galaxy.name, 'Tea Matrix')
        self.assertEqual(
            cluster.value, self._misp_type_value(custom, 'x_misp_value')
        )
        self.assertEqual(
            cluster.description,
            self._misp_type_value(custom, 'x_misp_description')
        )

    def _check_galaxy_fields(self, galaxy, stix_object, galaxy_type, galaxy_name):
        cluster = galaxy.clusters[0]
        self._assert_multiple_equal(galaxy.type, cluster.type, galaxy_type)
        self.assertEqual(galaxy.name, galaxy_name)
        self.assertEqual(cluster.value, stix_object.name)
        self.assertEqual(cluster.description, stix_object.description)
        return cluster.meta

    def _check_galaxy_fields_with_external_id(self, galaxy, stix_object, galaxy_type, galaxy_name):
        cluster = galaxy.clusters[0]
        self._assert_multiple_equal(galaxy.type, cluster.type, galaxy_type)
        self.assertEqual(galaxy.name, galaxy_name)
        external_id = None
        if hasattr(stix_object, 'external_references'):
            for external_reference in stix_object.external_references:
                if hasattr(external_reference, 'external_id'):
                    external_id = external_reference.external_id
                    break
        if external_id is None:
            self.assertEqual(cluster.value, stix_object.name)
        else:
            self.assertEqual(
                cluster.value, f"{stix_object.name} - {external_id}"
            )
        self.assertEqual(cluster.description, stix_object.description)
        return cluster.meta

    def _check_galaxy_with_undefined_labels(self, event, stix_object, errors):
        """A galaxy object no label can dispatch is dropped, never silently."""
        self.assertFalse(event.galaxies)
        self.assertTrue(
            any(
                stix_object.id in error
                for error in self._reported_messages(errors)
            ),
            f'{stix_object.id} was dropped without any error reported'
        )

    def _check_galaxy_without_name_label(self, stix_object, warnings):
        """The galaxy type label alone is enough to convert the object."""
        label_warnings = [
            warning for warning in self._reported_messages(warnings)
            if 'Missing MISP galaxy name label' in warning
        ]
        self.assertEqual(len(label_warnings), 1)
        self.assertIn(stix_object.id, label_warnings[0])

    def _check_generic_malware_galaxy(self, galaxy, malware):
        meta = self._check_galaxy_fields_with_external_id(
            galaxy, malware, 'mitre-malware', 'MITRE ATT&CK Malware'
        )
        if hasattr(malware, 'aliases'):
            self.assertEqual(meta['synonyms'], malware.aliases)
        if hasattr(malware, 'is_family'):
            self.assertEqual(meta['is_family'], malware.is_family)

    def _check_intrusion_set_galaxy(self, galaxy, intrusion_set):
        meta = self._check_galaxy_fields_with_external_id(
            galaxy, intrusion_set, 'mitre-intrusion-set',
            'MITRE ATT&CK Groups'
        )
        external_id, *urls = intrusion_set.external_references
        self.assertEqual(meta['external_id'], external_id.external_id)
        for ref, url in zip(meta['refs'], urls):
            self.assertEqual(ref, url.url)
        if hasattr(intrusion_set, 'aliases'):
            self.assertEqual(meta['synonyms'], intrusion_set.aliases)
        else:
            self.assertEqual(meta['synonyms'], [intrusion_set.name])

    def _check_malware_galaxy(self, galaxy, malware):
        meta = self._check_galaxy_fields_with_external_id(
            galaxy, malware, 'mitre-malware', 'MITRE ATT&CK Malware'
        )
        external_id, *urls = malware.external_references
        self.assertEqual(meta['external_id'], external_id.external_id)
        for ref, url in zip(meta['refs'], urls):
            self.assertEqual(ref, url.url)
        if hasattr(malware, 'aliases'):
            self.assertEqual(meta['synonyms'], malware.aliases)
        elif self._custom_value(malware, 'x_misp_synonyms') is not None:
            self.assertEqual(
                meta['synonyms'], self._custom_value(malware, 'x_misp_synonyms')
            )
        else:
            self.assertEqual(meta['synonyms'], [malware.name])
        if hasattr(malware, 'is_family'):
            self.assertEqual(meta['is_family'], malware.is_family)
        self.assertEqual(
            meta['mitre_platforms'],
            self._custom_value(malware, 'x_misp_mitre_platforms')
        )

    def _check_sector_galaxy(self, galaxy, identity):
        cluster = galaxy.clusters[0]
        self._assert_multiple_equal(galaxy.type, cluster.type, 'sector')
        self.assertEqual(galaxy.name, 'Sector')
        self.assertEqual(galaxy.description, identity.description)
        self.assertEqual(cluster.value, identity.name)

    @staticmethod
    def _stix_galaxy_events(version: str) -> list:
        # One event per generic STIX type, its cluster in the STIX Galaxy,
        # made from a STIX object of the version
        from .test_events import (
            get_event_with_stix_attack_pattern_galaxy,
            get_event_with_stix_campaign_galaxy,
            get_event_with_stix_course_of_action_galaxy,
            get_event_with_stix_intrusion_set_galaxy,
            get_event_with_stix_malware_galaxy,
            get_event_with_stix_threat_actor_galaxy,
            get_event_with_stix_tool_galaxy,
            get_event_with_stix_vulnerability_galaxy)
        return [
            get_event(version) for get_event in (
                get_event_with_stix_attack_pattern_galaxy,
                get_event_with_stix_campaign_galaxy,
                get_event_with_stix_course_of_action_galaxy,
                get_event_with_stix_intrusion_set_galaxy,
                get_event_with_stix_malware_galaxy,
                get_event_with_stix_threat_actor_galaxy,
                get_event_with_stix_tool_galaxy,
                get_event_with_stix_vulnerability_galaxy
            )
        ]

    def _check_stix_galaxies_round_trip(self, export_class, *events):
        """Each cluster of a STIX Galaxy travels as the STIX object its type
        names and comes back as the export took it: its type, its STIX
        version and its tag, under the galaxy misp-galaxy defines."""
        for content in events:
            event = MISPEvent()
            event.from_dict(**content)
            [cluster] = event.galaxies[0].clusters
            with self.subTest(cluster.type):
                export_parser = export_class()
                export_parser.parse_misp_event(event)
                exported_ids = [
                    stix_object.id
                    for stix_object in export_parser.bundle.objects
                ]
                self.assertIn(
                    f"{cluster.type.removeprefix('stix-')}--{cluster.uuid}",
                    exported_ids
                )
                self.parser = InternalSTIX2toMISPParser()
                self.parser.load_stix_bundle(export_parser.bundle)
                self.parser.parse_stix_bundle()
                [galaxy] = self.parser.misp_event.galaxies
                [imported_cluster] = galaxy.clusters
                self._check_shipped_galaxy(galaxy, cluster.type)
                self.assertEqual(imported_cluster.uuid, cluster.uuid)
                self.assertEqual(imported_cluster.type, cluster.type)
                self.assertEqual(
                    imported_cluster.meta['spec_version'],
                    cluster.meta['spec_version']
                )
                self.assertEqual(
                    imported_cluster.get('tag_name'), cluster.tag_name
                )
                self.assertEqual(dict(self.parser.errors), {})

    def _check_bundle_with_legacy_acs_marking_galaxies(self, bundle):
        """Before ACS markings went out as marking definitions, the export
        wrote their clusters as custom galaxy clusters, in a Legacy STIX
        Galaxy per STIX version. They come back in the STIX Galaxy, which
        holds the ACS markings of every version, each with the version its
        legacy type names, whatever the bundle's. The Cluster Tag each carried
        names its legacy type, which it no longer has: MISP names the cluster
        by its uuid instead."""
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(dict(self.parser.errors), {})
        event = self.parser.misp_event
        _, _, *custom_galaxies = bundle.objects
        [galaxy] = event.galaxies
        self._check_shipped_galaxy(galaxy, 'stix-acs-marking')
        spec_versions = {
            'stix-2.0-acs-marking': '2.0', 'stix-2.1-acs-marking': '2.1'
        }
        clusters = {cluster.uuid: cluster for cluster in galaxy.clusters}
        self.assertEqual(len(clusters), len(custom_galaxies))
        tag_names = {tag.name for tag in event.tags}
        for custom_galaxy in custom_galaxies:
            legacy_type = custom_galaxy['x_misp_type']
            spec_version = spec_versions[legacy_type]
            with self.subTest(legacy_type):
                cluster = clusters[custom_galaxy['id'].split('--')[1]]
                self.assertEqual(cluster.type, 'stix-acs-marking')
                self.assertEqual(cluster.value, custom_galaxy['x_misp_value'])
                self.assertEqual(
                    cluster.meta, {
                        **custom_galaxy.get('x_misp_meta', {}),
                        'spec_version': spec_version
                    }
                )
                self.assertIsNone(cluster.get('tag_name'))
        self.assertEqual(
            {tag_name for tag_name in tag_names if 'acs-marking' in tag_name},
            {
                f'misp-galaxy:stix-acs-marking="{cluster_uuid}"'
                for cluster_uuid in clusters
            }
        )

    @staticmethod
    def _legacy_galaxy_events() -> list:
        """One event per Legacy STIX Galaxy, its cluster carrying the Cluster
        Tag MISP stores for a cluster an instance made, which names it by its
        uuid, with the event the STIX 2 import makes of the same cluster
        now."""
        from .test_events import (
            get_event_with_custom_attack_pattern_galaxy,
            get_event_with_custom_campaign_galaxy,
            get_event_with_custom_course_of_action_galaxy,
            get_event_with_custom_intrusion_set_galaxy,
            get_event_with_custom_location_galaxy,
            get_event_with_custom_malware_galaxy,
            get_event_with_custom_threat_actor_galaxy,
            get_event_with_custom_tool_galaxy,
            get_event_with_custom_vulnerability_galaxy,
            get_event_with_stix_attack_pattern_galaxy,
            get_event_with_stix_campaign_galaxy,
            get_event_with_stix_course_of_action_galaxy,
            get_event_with_stix_intrusion_set_galaxy,
            get_event_with_stix_location_galaxy,
            get_event_with_stix_malware_galaxy,
            get_event_with_stix_threat_actor_galaxy,
            get_event_with_stix_tool_galaxy,
            get_event_with_stix_vulnerability_galaxy)
        getters = (
            (get_event_with_custom_attack_pattern_galaxy,
             get_event_with_stix_attack_pattern_galaxy),
            (get_event_with_custom_campaign_galaxy,
             get_event_with_stix_campaign_galaxy),
            (get_event_with_custom_course_of_action_galaxy,
             get_event_with_stix_course_of_action_galaxy),
            (get_event_with_custom_intrusion_set_galaxy,
             get_event_with_stix_intrusion_set_galaxy),
            (get_event_with_custom_malware_galaxy,
             get_event_with_stix_malware_galaxy),
            (get_event_with_custom_threat_actor_galaxy,
             get_event_with_stix_threat_actor_galaxy),
            (get_event_with_custom_tool_galaxy,
             get_event_with_stix_tool_galaxy),
            (get_event_with_custom_vulnerability_galaxy,
             get_event_with_stix_vulnerability_galaxy)
        )
        events = [
            (get_legacy_event(version), get_stix_event(version))
            for version in ('2.0', '2.1')
            for get_legacy_event, get_stix_event in getters
        ]
        events.append(
            (
                get_event_with_custom_location_galaxy(),
                get_event_with_stix_location_galaxy()
            )
        )
        for legacy_event, _ in events:
            for cluster in legacy_event['Event']['Galaxy'][0]['GalaxyCluster']:
                cluster['tag_name'] = (
                    f'misp-galaxy:{cluster["type"]}="{cluster["uuid"]}"'
                )
        return events

    def _check_legacy_galaxies_round_trip(self, export_class):
        """Each cluster of a Legacy STIX Galaxy comes back as the STIX 2
        import makes it now: in the STIX Galaxy of its type, with the STIX
        version its legacy type names, whatever the bundle's, and with the
        Cluster Tag it carried under the STIX Galaxy type. The galaxy goes as
        misp-galaxy defines it, whether the bundle carries the uuid of the
        legacy one or not."""
        for legacy_content, stix_content in self._legacy_galaxy_events():
            event = MISPEvent()
            event.from_dict(**legacy_content)
            [expected] = stix_content['Event']['Galaxy'][0]['GalaxyCluster']
            for galaxy_uuid_label in (True, False):
                with self.subTest(
                        event.galaxies[0].type,
                        galaxy_uuid_label=galaxy_uuid_label):
                    galaxy = self._import_exported_galaxy(
                        export_class, event,
                        galaxy_uuid_label=galaxy_uuid_label
                    )
                    [cluster] = galaxy.clusters
                    self._check_shipped_galaxy(galaxy, expected['type'])
                    self.assertEqual(cluster.uuid, expected['uuid'])
                    self.assertEqual(cluster.type, expected['type'])
                    self.assertEqual(
                        cluster.meta['spec_version'],
                        expected['meta']['spec_version']
                    )
                    self.assertEqual(
                        cluster.get('tag_name'), expected['tag_name']
                    )
                    self.assertIn(
                        expected['tag_name'],
                        [tag.name for tag in self.parser.misp_event.tags]
                    )

    def _check_legacy_galaxies_round_trip_as_tags(self, export_class):
        """Imported as tags, each cluster of a Legacy STIX Galaxy is the
        Cluster Tag it carried, under the STIX Galaxy type."""
        for legacy_content, stix_content in self._legacy_galaxy_events():
            [expected] = stix_content['Event']['Galaxy'][0]['GalaxyCluster']
            with self.subTest(legacy_content['Event']['Galaxy'][0]['type']):
                self.parser = InternalSTIX2toMISPParser()
                _, imported = self._export_and_import(
                    export_class, legacy_content, galaxies_as_tags=True
                )
                self.assertEqual(imported.galaxies, [])
                self.assertEqual(
                    [
                        tag.name for tag in imported.tags
                        if tag.name.startswith('misp-galaxy:stix-')
                    ],
                    [expected['tag_name']]
                )

    def _check_carried_galaxy_uuid_round_trip(self, export_class):
        """A Custom Galaxy goes with the uuid its clusters carry: nothing else
        names it to another instance, since galaxy types are not unique in
        MISP. A galaxy misp-galaxy defines goes as defined, whatever uuid
        its clusters carry."""
        # The uuid each galaxy is sent with: the second is the one
        # misp-galaxy defines for `tea-matrix`
        expected_uuids = {
            'coffee-matrix': _CARRIED_GALAXY_UUID,
            'tea-matrix': 'c5f2dfb4-21a1-42d8-a452-1d3c36a204ff'
        }
        for galaxy_type, galaxy_uuid in expected_uuids.items():
            with self.subTest(galaxy_type):
                galaxy = self._import_exported_galaxy(
                    export_class, self._custom_galaxy_event(
                        galaxy_type, _CARRIED_GALAXY_UUID
                    )
                )
                [cluster] = galaxy.clusters
                self._assert_multiple_equal(
                    galaxy.type, cluster.type, galaxy_type
                )
                self.assertEqual(galaxy.uuid, galaxy_uuid)
                self.assertEqual(dict(self.parser.warnings), {})

    def _check_ignored_galaxy_uuid(self, export_class):
        """A carried galaxy uuid that is malformed, or that misp-galaxy gives
        a galaxy of another type, is not sent: MISP hands an existing galaxy
        back by uuid alone, and the cluster would sit in it under a type it
        does not have. One Warning says so."""
        # The second carried uuid is the one of the `360net` galaxy
        for carried_uuid in ('not-a-uuid',
                             '20de4abf-f000-48ec-a929-3cdc5c2f3c23'):
            with self.subTest(carried_uuid=carried_uuid):
                galaxy = self._import_exported_galaxy(
                    export_class,
                    self._custom_galaxy_event('coffee-matrix', carried_uuid)
                )
                self.assertEqual(galaxy.type, 'coffee-matrix')
                self.assertIsNone(galaxy.get('uuid'))
                self.assertEqual(
                    len(self._reports_matching(
                        self.parser.warnings, carried_uuid
                    )), 1
                )

    @staticmethod
    def _custom_galaxy_event(galaxy_type: str, galaxy_uuid: str) -> MISPEvent:
        from .test_events import get_event_with_custom_galaxy
        content = get_event_with_custom_galaxy()
        galaxy = content['Event']['Galaxy'][0]
        galaxy.update({'type': galaxy_type, 'uuid': galaxy_uuid})
        for cluster in galaxy['GalaxyCluster']:
            cluster['type'] = galaxy_type
        event = MISPEvent()
        event.from_dict(**content)
        return event

    def _import_exported_galaxy(
            self, export_class, event: MISPEvent,
            galaxy_uuid_label: bool = True) -> MISPGalaxy:
        from misp_stix_converter.tools import load_stix2_content
        export_parser = export_class()
        export_parser.parse_misp_event(event)
        bundle = export_parser.bundle
        if not galaxy_uuid_label:
            # The bundle as the export wrote it before clusters carried their
            # galaxy uuid
            content = json.loads(bundle.serialize())
            for stix_object in content['objects']:
                if 'labels' in stix_object:
                    stix_object['labels'] = [
                        label for label in stix_object['labels']
                        if not label.startswith('misp:galaxy-uuid=')
                    ]
            bundle = load_stix2_content(content)
        self.parser = InternalSTIX2toMISPParser()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(dict(self.parser.errors), {})
        [galaxy] = self.parser.misp_event.galaxies
        return galaxy

    def _check_threat_actor_galaxy(self, galaxy, threat_actor):
        meta = self._check_galaxy_fields(
            galaxy, threat_actor, 'threat-actor', 'Threat Actor'
        )
        self.assertEqual(meta['synonyms'], threat_actor.aliases)
        self.assertEqual(
            meta['cfr-type-of-incident'],
            self._custom_value(threat_actor, 'x_misp_cfr_type_of_incident')
        )

    def _check_tool_galaxy(self, galaxy, tool):
        meta = self._check_galaxy_fields_with_external_id(
            galaxy, tool, 'mitre-tool', 'MITRE ATT&CK Tools'
        )
        if hasattr(tool, 'aliases'):
            self.assertEqual(meta['synonyms'], tool.aliases)
        else:
            self.assertEqual(
                meta['synonyms'], self._custom_value(tool, 'x_misp_synonyms')
            )
        external_id, *urls = tool.external_references
        self.assertEqual(meta['external_id'], external_id.external_id)
        for ref, url in zip(meta['refs'], urls):
            self.assertEqual(ref, url.url)
        self.assertEqual(
            meta['mitre_platforms'],
            self._custom_value(tool, 'x_misp_mitre_platforms')
        )

    def _check_vulnerability_galaxy(self, galaxy, vulnerability):
        meta = self._check_galaxy_fields(
            galaxy, vulnerability, 'branded-vulnerability',
            'Branded Vulnerability'
        )
        self.assertEqual(
            meta['aliases'][0],
            vulnerability.external_references[0]['external_id']
        )

    ################################################################################
    #                       MISP OBJECTS CHECKING FUNCTIONS.                       #
    ################################################################################

    def _check_android_app_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 3)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        name, certificate, domain = attributes
        _name, _certificate, _domain = pattern[1:-1].split(' AND ')
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, self._get_pattern_value(_name))
        self.assertEqual(certificate.type, 'sha1')
        self.assertEqual(certificate.object_relation, 'certificate')
        self.assertEqual(certificate.value, self._get_pattern_value(_certificate))
        self.assertEqual(domain.type, 'domain')
        self.assertEqual(domain.object_relation, 'domain')
        self.assertEqual(domain.value, self._get_pattern_value(_domain))

    def _check_android_app_observable_object(self, attributes, observable, pattern):
        self.assertEqual(len(attributes), 3)
        self._check_attributes_ids_flag('software', pattern, *attributes)
        name, certificate, domain = attributes
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, observable.name)
        self.assertEqual(certificate.type, 'sha1')
        self.assertEqual(certificate.object_relation, 'certificate')
        self.assertEqual(certificate.value, self._custom_value(observable, 'x_misp_certificate'))
        self.assertEqual(domain.type, 'domain')
        self.assertEqual(domain.object_relation, 'domain')
        self.assertEqual(domain.value, self._custom_value(observable, 'x_misp_domain'))

    def _check_asn_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 4)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        number, _name, _subnet1, _subnet2 = pattern[1:-1].split(' AND ')
        asn, name, subnet1, subnet2 = attributes
        self.assertEqual(asn.type, 'AS')
        self.assertEqual(asn.object_relation, 'asn')
        self.assertEqual(asn.value, f'AS{int(self._get_pattern_value(number))}')
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'description')
        self.assertEqual(name.value, self._get_pattern_value(_name))
        self.assertEqual(subnet1.type, 'ip-src')
        self.assertEqual(subnet1.object_relation, 'subnet-announced')
        self.assertEqual(subnet1.value, self._get_pattern_value(_subnet1))
        self.assertEqual(subnet2.type, 'ip-src')
        self.assertEqual(subnet2.object_relation, 'subnet-announced')
        self.assertEqual(subnet2.value, self._get_pattern_value(_subnet2))

    def _check_asn_observable_object(self, attributes, observable, pattern):
        self.assertEqual(len(attributes), 4)
        self._check_attributes_ids_flag('autonomous-system', pattern, *attributes)
        asn, description, *subnets_announced = attributes
        self.assertEqual(asn.type, 'AS')
        self.assertEqual(asn.object_relation, 'asn')
        self.assertEqual(asn.value, observable.number)
        self.assertEqual(description.type, 'text')
        self.assertEqual(description.object_relation, 'description')
        self.assertEqual(description.value, observable.name)
        subnets = self._custom_value(observable, 'x_misp_subnet_announced')
        for attribute, subnet in zip(subnets_announced, subnets):
            self.assertEqual(attribute.type, 'ip-src')
            self.assertEqual(attribute.object_relation, 'subnet-announced')
            self.assertEqual(attribute.value, subnet)

    def _check_attack_pattern_object(self, misp_object, attack_pattern, *url_references):
        self.assertEqual(misp_object.uuid, attack_pattern.id.split('--')[1])
        self.assertEqual(misp_object.name, attack_pattern.type)
        self._assert_multiple_equal(
            misp_object.timestamp, attack_pattern.created, attack_pattern.modified
        )
        self._check_object_labels(misp_object, attack_pattern.labels)
        summary, name, prerequisites, weakness1, weakness2, solution, capec_id, *references = misp_object.attributes
        self.assertEqual(summary.value, attack_pattern.description)
        self.assertEqual(name.value, attack_pattern.name)
        self.assertEqual(
            prerequisites.value,
            self._custom_value(attack_pattern, 'x_misp_prerequisites')
        )
        self.assertEqual(
            [weakness1.value, weakness2.value],
            self._custom_value(attack_pattern, 'x_misp_related_weakness')
        )
        self.assertEqual(
            solution.value,
            self._custom_value(attack_pattern, 'x_misp_solutions')
        )
        self.assertEqual(
            f"CAPEC-{capec_id.value}",
            attack_pattern.external_references[0].external_id
        )
        self._check_object_attribute_uuid(capec_id, attack_pattern.id)
        self.assertEqual(len(references), len(url_references))
        for attribute, reference in zip(references, url_references):
            self.assertEqual(attribute.type, 'link')
            self.assertEqual(attribute.object_relation, 'references')
            self.assertEqual(attribute.value, reference.url)
            self._check_object_attribute_uuid(attribute, attack_pattern.id)

    def _check_attributes_ids_flag(self, feature, pattern, *attributes):
        pattern_values = [value[-1] for value in pattern[feature]]
        for attribute in attributes:
            if isinstance(attribute.value, str) and '|' in attribute.value:
                if any(value in pattern_values for value in attribute.value.split('|')):
                    self.assertTrue(attribute.to_ids)
                    continue
            if str(attribute.value) in pattern_values:
                self.assertTrue(attribute.to_ids)
                continue
            self.assertFalse(attribute.to_ids)

    def _check_course_of_action_object(self, misp_object, course_of_action):
        self.assertEqual(misp_object.uuid, course_of_action.id.split('--')[1])
        self.assertEqual(misp_object.name, course_of_action.type)
        self._assert_multiple_equal(
            misp_object.timestamp, course_of_action.created,
            course_of_action.modified
        )
        self._check_object_labels(misp_object, course_of_action.labels)
        name, description, *attributes = misp_object.attributes
        self.assertEqual(name.value, course_of_action.name)
        self.assertEqual(description.value, course_of_action.description)
        for attribute in attributes:
            self.assertEqual(
                attribute.value,
                self._custom_value(
                    course_of_action, f"x_misp_{attribute.object_relation}"
                )
            )

    def _check_cpe_asset_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 6)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        cpe, language, product, vendor, version, description = attributes
        cpe_pattern, language_pattern, name, vendor_pattern, version_pattern, description_pattern = pattern[1:-1].split(' AND ')
        self.assertEqual(cpe.type, 'cpe')
        self.assertEqual(cpe.object_relation, 'cpe')
        self.assertEqual(cpe.value, self._get_pattern_value(cpe_pattern))
        self.assertEqual(language.type, 'text')
        self.assertEqual(language.object_relation, 'language')
        self.assertEqual(language.value, self._get_pattern_value(language_pattern))
        self.assertEqual(product.type, 'text')
        self.assertEqual(product.object_relation, 'product')
        self.assertEqual(product.value, self._get_pattern_value(name))
        self.assertEqual(vendor.type, 'text')
        self.assertEqual(vendor.object_relation, 'vendor')
        self.assertEqual(vendor.value, self._get_pattern_value(vendor_pattern))
        self.assertEqual(version.type, 'text')
        self.assertEqual(version.object_relation, 'version')
        self.assertEqual(version.value, self._get_pattern_value(version_pattern))
        self.assertEqual(description.type, 'text')
        self.assertEqual(description.object_relation, 'description')
        self.assertEqual(description.value, self._get_pattern_value(description_pattern))

    def _check_cpe_asset_observable_object(self, attributes, observable, pattern):
        self.assertEqual(len(attributes), 6)
        self._check_attributes_ids_flag('software', pattern, *attributes)
        cpe, language, product, vendor, version, description = attributes
        self.assertEqual(cpe.type, 'cpe')
        self.assertEqual(cpe.object_relation, 'cpe')
        self.assertEqual(cpe.value, observable.cpe)
        self.assertEqual(language.type, 'text')
        self.assertEqual(language.object_relation, 'language')
        self.assertEqual(language.value, observable.languages[0])
        self.assertEqual(product.type, 'text')
        self.assertEqual(product.object_relation, 'product')
        self.assertEqual(product.value, observable.name)
        self.assertEqual(vendor.type, 'text')
        self.assertEqual(vendor.object_relation, 'vendor')
        self.assertEqual(vendor.value, observable.vendor)
        self.assertEqual(version.type, 'text')
        self.assertEqual(version.object_relation, 'version')
        self.assertEqual(version.value, observable.version)
        self.assertEqual(description.type, 'text')
        self.assertEqual(description.object_relation, 'description')
        self.assertEqual(description.value, self._custom_value(observable, 'x_misp_description'))

    def _check_credential_indicator_object(self, attributes, pattern_list):
        self.assertEqual(len(attributes), 7)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        username, password, *attributes = attributes
        user_id, credential, *patterns = pattern_list
        self.assertEqual(username.type, 'text')
        self.assertEqual(username.object_relation, 'username')
        self.assertEqual(username.value, self._get_pattern_value(user_id))
        self.assertEqual(password.type, 'text')
        self.assertEqual(password.object_relation, 'password')
        self.assertEqual(password.value, self._get_pattern_value(credential))
        for attribute, pattern in zip(attributes, patterns):
            self.assertEqual(attribute.type, 'text')
            identifier, value = pattern.split (' = ')
            self.assertIn(
                identifier.split(':')[1],
                self._misp_value_pattern_paths(
                    f'x_misp_{attribute.object_relation}'
                )
            )
            self.assertEqual(attribute.value, value.strip("'"))

    def _check_credential_observable_object(self, attributes, observable, pattern):
        self.assertEqual(len(attributes), 7)
        self._check_attributes_ids_flag('user-account', pattern, *attributes)
        username, password, *attributes = attributes
        self.assertEqual(username.type, 'text')
        self.assertEqual(username.object_relation, 'username')
        self.assertEqual(username.value, observable.user_id)
        features = ('format', 'notification', 'origin', 'text', 'type')
        for attribute, feature in zip(attributes, features):
            self.assertEqual(attribute.type, 'text')
            self.assertEqual(
                attribute.object_relation,
                feature
            )
            self.assertEqual(
                attribute.value,
                self._custom_value(observable, f'x_misp_{feature}')
            )
        return password

    def _check_custom_object(self, misp_object, custom_object):
        self.assertEqual(misp_object.uuid, custom_object['id'].split('--')[1])
        self.assertEqual(
            misp_object.name, self._misp_type_value(custom_object, 'x_misp_name')
        )
        self.assertEqual(
            getattr(misp_object, 'meta-category'),
            self._misp_type_value(custom_object, 'x_misp_meta_category')
        )
        self.assertEqual(
            misp_object.timestamp,
            self._stix_timestamp(custom_object['modified'])
        )
        custom_attributes = self._misp_type_value(
            custom_object, 'x_misp_attributes'
        )
        self.assertEqual(len(misp_object.attributes), len(custom_attributes))
        for attribute, custom_attribute in zip(misp_object.attributes, custom_attributes):
            self.assertEqual(attribute.type, custom_attribute['type'])
            self.assertEqual(attribute.object_relation, custom_attribute['object_relation'])
            self.assertEqual(attribute.value, custom_attribute['value'])
            for feature in ('uuid', 'to_ids', 'comment'):
                if feature in custom_attribute:
                    self.assertEqual(
                        getattr(attribute, feature),
                        custom_attribute[feature]
                    )
            if 'data' in custom_attribute:
                self.assertEqual(
                    self._get_data_value(attribute.data),
                    custom_attribute['data']
                )

    def _check_custom_object_invalid_name(
            self, misp_object, custom_object, warnings):
        rejected_name = self._misp_type_value(custom_object, 'x_misp_name')
        # The name never reached template resolution: the object is generic,
        # and carries no field that could only come from a template file.
        self.assertEqual(misp_object.name, 'unknown-template')
        self.assertFalse(misp_object._known_template)
        object_fields = misp_object.to_dict()
        for template_field in ('template_uuid', 'template_version',
                               'description'):
            self.assertNotIn(
                template_field, object_fields,
                f'`{template_field}` should not be read from a file'
            )
        self.assertNotEqual(
            getattr(misp_object, 'meta-category', None),
            PLANTED_TEMPLATE['meta-category']
        )
        # The meta-category still comes from the STIX content itself.
        self.assertEqual(
            misp_object.category,
            self._misp_type_value(custom_object, 'x_misp_meta_category')
        )
        # Nothing is lost: the rejected name is kept as data.
        self.assertIn(rejected_name, misp_object.comment)
        name_warnings = [
            warning for parser_warnings in warnings.values()
            for warning in parser_warnings
            if 'Invalid MISP object template name' in warning
        ]
        self.assertEqual(len(name_warnings), 1)
        self.assertIn(custom_object['id'], name_warnings[0])
        self.assertIn(rejected_name, name_warnings[0])
        return misp_object

    def _check_custom_object_injected_fields(
            self, misp_object, custom_object, warnings):
        custom_attribute = self._misp_type_value(
            custom_object, 'x_misp_attributes'
        )[0]
        attribute = misp_object.attributes[0]
        self.assertEqual(attribute.type, custom_attribute['type'])
        self.assertEqual(
            attribute.object_relation, custom_attribute['object_relation']
        )
        self.assertEqual(attribute.value, custom_attribute['value'])
        self.assertEqual(attribute.category, custom_attribute['category'])
        self.assertEqual(attribute.comment, custom_attribute['comment'])
        self.assertEqual(attribute.to_ids, custom_attribute['to_ids'])
        self.assertEqual(attribute.uuid, custom_attribute['uuid'])
        injected_fields = ['distribution', 'sharing_group_id', 'deleted', 'Tag']
        if custom_object['type'] == 'misp-object':
            # The Extension Syntax writes the first seen time of an item
            self.assertEqual(
                attribute.first_seen,
                self._stix_timestamp(custom_attribute['first_seen'])
            )
        else:
            injected_fields.append('first_seen')
        attribute_fields = attribute.to_dict()
        for injected_field in injected_fields:
            self.assertNotIn(
                injected_field, attribute_fields,
                f'`{injected_field}` should not be set from STIX content'
            )
        dropped_fields_warning, = (
            warning for parser_warnings in warnings.values()
            for warning in parser_warnings
            if warning.startswith('Dropped attribute fields')
        )
        self.assertEqual(
            dropped_fields_warning.split(': ')[-1],
            ', '.join(sorted(injected_fields))
        )
        self.assertIn(custom_object['id'], dropped_fields_warning)

    def _check_domain_ip_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 4)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        domain_pattern, hostname_pattern, resolves_to_ref, port_pattern = pattern[1:-1].split(' AND ')
        domain, hostname, ip, port = attributes
        self.assertEqual(domain.type, 'domain')
        self.assertEqual(domain.object_relation, 'domain')
        self.assertEqual(domain.value, self._get_pattern_value(domain_pattern))
        self.assertEqual(hostname.type, 'hostname')
        self.assertEqual(hostname.object_relation, 'hostname')
        self.assertEqual(hostname.value, self._get_pattern_value(hostname_pattern))
        self.assertEqual(ip.type, 'ip-dst')
        self.assertEqual(ip.object_relation, 'ip')
        self.assertEqual(ip.value, self._get_pattern_value(resolves_to_ref))
        self.assertEqual(port.type, 'port')
        self.assertEqual(port.object_relation, 'port')
        self.assertEqual(port.value, self._get_pattern_value(port_pattern))

    def _check_email_indicator_object(self, attributes, pattern, indicator_id):
        self.assertEqual(len(attributes), 18)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        _to, to_dn, cc1, cc1_dn, cc2, cc2_dn, bcc, bcc_dn, _from, from_dn, message_id, reply_to, subject, x_mailer, user_agent, boundary, *attachments = attributes
        self.assertEqual(_to.type, 'email-dst')
        self.assertEqual(_to.object_relation, 'to')
        self.assertEqual(_to.value, pattern['to_refs[0].value'])
        self.assertEqual(to_dn.type, 'email-dst-display-name')
        self.assertEqual(to_dn.object_relation, 'to-display-name')
        self.assertEqual(to_dn.value, pattern['to_refs[0].display_name'])
        self.assertEqual(cc1.type, 'email-dst')
        self.assertEqual(cc1.object_relation, 'cc')
        self.assertEqual(cc1.value, pattern['cc_refs[0].value'])
        self.assertEqual(cc1_dn.type, 'email-dst-display-name')
        self.assertEqual(cc1_dn.object_relation, 'cc-display-name')
        self.assertEqual(cc1_dn.value, pattern['cc_refs[0].display_name'])
        self.assertEqual(cc2.type, 'email-dst')
        self.assertEqual(cc2.object_relation, 'cc')
        self.assertEqual(cc2.value, pattern['cc_refs[1].value'])
        self.assertEqual(cc2_dn.type, 'email-dst-display-name')
        self.assertEqual(cc2_dn.object_relation, 'cc-display-name')
        self.assertEqual(cc2_dn.value, pattern['cc_refs[1].display_name'])
        self.assertEqual(bcc.type, 'email-dst')
        self.assertEqual(bcc.object_relation, 'bcc')
        self.assertEqual(bcc.value, pattern['bcc_refs[0].value'])
        self.assertEqual(bcc_dn.type, 'email-dst-display-name')
        self.assertEqual(bcc_dn.object_relation, 'bcc-display-name')
        self.assertEqual(bcc_dn.value, pattern['bcc_refs[0].display_name'])
        self.assertEqual(_from.type, 'email-src')
        self.assertEqual(_from.object_relation, 'from')
        self.assertEqual(_from.value, pattern['from_ref.value'])
        self.assertEqual(from_dn.type, 'email-src-display-name')
        self.assertEqual(from_dn.object_relation, 'from-display-name')
        self.assertEqual(from_dn.value, pattern['from_ref.display_name'])
        self.assertEqual(message_id.type, 'email-message-id')
        self.assertEqual(message_id.object_relation, 'message-id')
        self.assertEqual(message_id.value, pattern['message_id' if 'message_id' in pattern else 'x_misp_message_id'])
        self.assertEqual(reply_to.type, 'email-reply-to')
        self.assertEqual(reply_to.object_relation, 'reply-to')
        self.assertEqual(reply_to.value, pattern['additional_header_fields.reply_to'])
        self.assertEqual(subject.type, 'email-subject')
        self.assertEqual(subject.object_relation, 'subject')
        self.assertEqual(subject.value, pattern['subject'])
        self.assertEqual(x_mailer.type, 'email-x-mailer')
        self.assertEqual(x_mailer.object_relation, 'x-mailer')
        self.assertEqual(x_mailer.value, pattern['additional_header_fields.x_mailer'])
        self.assertEqual(user_agent.type, 'text')
        self.assertEqual(user_agent.object_relation, 'user-agent')
        self.assertEqual(
            user_agent.value,
            self._pattern_misp_value(pattern, 'x_misp_user_agent')
        )
        self.assertEqual(boundary.type, 'email-mime-boundary')
        self.assertEqual(boundary.object_relation, 'mime-boundary')
        self.assertEqual(
            boundary.value,
            self._pattern_misp_value(pattern, 'x_misp_mime_boundary')
        )
        for index, attribute in enumerate(attachments):
            self.assertEqual(attribute.type, 'attachment')
            self.assertEqual(attribute.object_relation, pattern[f'body_multipart[{index}].content_disposition'])
            self.assertEqual(attribute.value, pattern[f'body_multipart[{index}].body_raw_ref.name'])
            self._check_object_attribute_uuid(
                attribute,
                f'{indicator_id} - body_multipart - {index}'
            )

    def _check_email_observable_object(self, attributes, observables, pattern):
        self.assertEqual(len(attributes), 18)
        self._check_attributes_ids_flag('email-message', pattern, *attributes)
        (_from, _from_dn, _to, _to_dn, cc1, cc1_dn, cc2, cc2_dn, bcc, bcc_dn, subject,
         message_id, boundary, user_agent, reply_to, x_mailer, *attachments) = attributes
        message, addr1, addr2, addr3, addr4, addr5, file1, file2 = observables.values()
        self.assertEqual(_from.type, 'email-src')
        self.assertEqual(_from.object_relation, 'from')
        self.assertEqual(_from.value, addr1.value)
        self.assertEqual(_from_dn.type, 'email-src-display-name')
        self.assertEqual(_from_dn.object_relation, 'from-display-name')
        self.assertEqual(_from_dn.value, addr1.display_name)
        self.assertEqual(_to.type, 'email-dst')
        self.assertEqual(_to.object_relation, 'to')
        self.assertEqual(_to.value, addr2.value)
        self.assertEqual(_to_dn.type, 'email-dst-display-name')
        self.assertEqual(_to_dn.object_relation, 'to-display-name')
        self.assertEqual(_to_dn.value, addr2.display_name)
        self.assertEqual(cc1.type, 'email-dst')
        self.assertEqual(cc1.object_relation, 'cc')
        self.assertEqual(cc1.value, addr3.value)
        self.assertEqual(cc1_dn.type, 'email-dst-display-name')
        self.assertEqual(cc1_dn.object_relation, 'cc-display-name')
        self.assertEqual(cc1_dn.value, addr3.display_name)
        self.assertEqual(cc2.type, 'email-dst')
        self.assertEqual(cc2.object_relation, 'cc')
        self.assertEqual(cc2.value, addr4.value)
        self.assertEqual(cc2_dn.type, 'email-dst-display-name')
        self.assertEqual(cc2_dn.object_relation, 'cc-display-name')
        self.assertEqual(cc2_dn.value, addr4.display_name)
        self.assertEqual(bcc.type, 'email-dst')
        self.assertEqual(bcc.object_relation, 'bcc')
        self.assertEqual(bcc.value, addr5.value)
        self.assertEqual(bcc_dn.type, 'email-dst-display-name')
        self.assertEqual(bcc_dn.object_relation, 'bcc-display-name')
        self.assertEqual(bcc_dn.value, addr5.display_name)
        self.assertEqual(subject.type, 'email-subject')
        self.assertEqual(subject.object_relation, 'subject')
        self.assertEqual(subject.value, message.subject)
        self.assertEqual(boundary.type, 'email-mime-boundary')
        self.assertEqual(boundary.object_relation, 'mime-boundary')
        self.assertEqual(boundary.value, self._custom_value(message, 'x_misp_mime_boundary'))
        self.assertEqual(user_agent.type, 'text')
        self.assertEqual(user_agent.object_relation, 'user-agent')
        self.assertEqual(user_agent.value, self._custom_value(message, 'x_misp_user_agent'))
        additional_header = message.additional_header_fields
        self.assertEqual(reply_to.type, 'email-reply-to')
        self.assertEqual(reply_to.object_relation, 'reply-to')
        self.assertEqual(reply_to.value, additional_header['Reply-To'])
        self.assertEqual(x_mailer.type, 'email-x-mailer')
        self.assertEqual(x_mailer.object_relation, 'x-mailer')
        self.assertEqual(x_mailer.value, additional_header['X-Mailer'])
        for attribute, body, observable in zip(attachments, message.body_multipart, (file1, file2)):
            self.assertEqual(attribute.type, 'email-attachment')
            self.assertEqual(
                attribute.object_relation,
                body['content_disposition'].split(';')[0]
            )
            self.assertEqual(attribute.value, observable.name)
        return message_id

    def _check_employee_object(self, misp_object, identity):
        self.assertEqual(misp_object.uuid, identity.id.split('--')[1])
        self.assertEqual(misp_object.name, 'employee')
        self._assert_multiple_equal(
            misp_object.timestamp, identity.created, identity.modified
        )
        self._check_object_labels(misp_object, identity.labels)
        name, description, employee_type, email = misp_object.attributes
        self.assertEqual(name.value, identity.name)
        self.assertEqual(description.value, identity.description)
        self.assertEqual(
            identity.contact_information,
            f"{email.object_relation}: {email.value}"
        )
        return employee_type

    def _check_employee_object_with_bare_contact_information(
            self, misp_object, identity):
        self.assertEqual(misp_object.uuid, identity.id.split('--')[1])
        self.assertEqual(misp_object.name, 'employee')
        name, employee_type, contact_information = misp_object.attributes
        self.assertEqual(name.value, identity.name)
        self.assertEqual(contact_information.type, 'text')
        self.assertEqual(
            contact_information.object_relation, 'contact_information'
        )
        self.assertEqual(
            contact_information.value, identity.contact_information
        )
        self._check_object_attribute_uuid(contact_information, identity.id)
        return employee_type

    def _check_facebook_account_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 4)
        user_id, account_login, link_pattern, *avatar_pattern = pattern[1:-1].split(' AND ')[1:]
        account_id, account_name, link, avatar = attributes
        self.assertEqual(account_id.type, 'text')
        self.assertEqual(account_id.object_relation, 'account-id')
        self.assertEqual(account_id.value, self._get_pattern_value(user_id))
        self.assertEqual(account_name.type, 'text')
        self.assertEqual(account_name.object_relation, 'account-name')
        self.assertEqual(account_name.value, self._get_pattern_value(account_login))
        self.assertEqual(link.type, 'link')
        self.assertEqual(link.object_relation, 'link')
        self.assertEqual(link.value, self._get_pattern_value(link_pattern))
        self.assertEqual(avatar.type, 'attachment')
        self.assertEqual(avatar.object_relation, 'user-avatar')
        avatar_data, avatar_value = avatar_pattern
        self.assertEqual(avatar.value, self._get_pattern_value(avatar_value))
        self.assertEqual(
            self._get_data_value(avatar.data),
            self._get_pattern_value(avatar_data)
        )

    def _check_facebook_account_observable_object(self, attributes, observable, pattern):
        self.assertEqual(len(attributes), 4)
        self._check_attributes_ids_flag('user-account', pattern, *attributes)
        account_id, account_name, link, avatar = attributes
        self.assertEqual(account_id.type, 'text')
        self.assertEqual(account_id.object_relation, 'account-id')
        self.assertEqual(account_id.value, observable.user_id)
        self.assertEqual(account_name.type, 'text')
        self.assertEqual(account_name.object_relation, 'account-name')
        self.assertEqual(account_name.value, observable.account_login)
        self.assertEqual(link.type, 'link')
        self.assertEqual(link.object_relation, 'link')
        self.assertEqual(link.value, self._custom_value(observable, 'x_misp_link'))
        self.assertEqual(avatar.type, 'attachment')
        self.assertEqual(avatar.object_relation, 'user-avatar')
        self.assertEqual(
            avatar.value, self._custom_value(observable, 'x_misp_user_avatar')['value']
        )
        self.assertEqual(
            self._get_data_value(avatar.data),
            self._custom_value(observable, 'x_misp_user_avatar')['data']
        )

    def _check_file_and_pe_observable_object(self, file_attributes, pe_attributes, section_attributes, observable, pattern):
        self._check_attributes_ids_flag('file', pattern, *file_attributes, *pe_attributes, *section_attributes)
        self.assertEqual(len(file_attributes), 6)
        md5, sha1, sha256, filename, size, entropy = file_attributes
        self.assertEqual(md5.type, 'md5')
        self.assertEqual(md5.object_relation, 'md5')
        self.assertEqual(md5.value, observable.hashes['MD5'])
        self.assertEqual(sha1.type, 'sha1')
        self.assertEqual(sha1.object_relation, 'sha1')
        self.assertEqual(sha1.value, observable.hashes['SHA-1'])
        self.assertEqual(sha256.type, 'sha256')
        self.assertEqual(sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, observable.hashes['SHA-256'])
        self.assertEqual(filename.type, 'filename')
        self.assertEqual(filename.object_relation, 'filename')
        self.assertEqual(filename.value, observable.name)
        self.assertEqual(size.type, 'size-in-bytes')
        self.assertEqual(size.object_relation, 'size-in-bytes')
        self.assertEqual(size.value, observable.size)
        self.assertEqual(entropy.type, 'float')
        self.assertEqual(entropy.object_relation, 'entropy')
        self.assertEqual(
            entropy.value, self._custom_value(observable, 'x_misp_entropy')
        )
        self.assertEqual(len(pe_attributes), 15)
        (entrypoint, imphash, number, pe_type, company_name, compilation, description, file_version,
         impfuzzy, internal, lang_id, legal, original, name, product_version) = pe_attributes
        extension = observable.extensions['windows-pebinary-ext']
        room = self._nested_room(observable, 'windows_pebinary_ext')
        self.assertEqual(entrypoint.type, 'text')
        self.assertEqual(entrypoint.object_relation, 'entrypoint-address')
        self.assertEqual(entrypoint.value, extension.optional_header['address_of_entry_point'])
        self.assertEqual(imphash.type, 'imphash')
        self.assertEqual(imphash.object_relation, 'imphash')
        self.assertEqual(imphash.value, extension.imphash)
        self.assertEqual(number.type, 'counter')
        self.assertEqual(number.object_relation, 'number-sections')
        self.assertEqual(number.value, extension.number_of_sections)
        self.assertEqual(pe_type.type, 'text')
        self.assertEqual(pe_type.object_relation, 'type')
        self.assertEqual(pe_type.value, extension.pe_type)
        self.assertEqual(company_name.type, 'text')
        self.assertEqual(company_name.object_relation, 'company-name')
        self.assertEqual(company_name.value, self._custom_value(extension, 'x_misp_company_name', room))
        self.assertEqual(compilation.type, 'datetime')
        self.assertEqual(compilation.object_relation, 'compilation-timestamp')
        self.assertEqual(
            compilation.value,
            self._datetime_from_str(self._custom_value(extension, 'x_misp_compilation_timestamp', room))
        )
        self.assertEqual(description.type, 'text')
        self.assertEqual(description.object_relation, 'file-description')
        self.assertEqual(description.value, self._custom_value(extension, 'x_misp_file_description', room))
        self.assertEqual(file_version.type, 'text')
        self.assertEqual(file_version.object_relation, 'file-version')
        self.assertEqual(file_version.value, self._custom_value(extension, 'x_misp_file_version', room))
        self.assertEqual(impfuzzy.type, 'impfuzzy')
        self.assertEqual(impfuzzy.object_relation, 'impfuzzy')
        self.assertEqual(impfuzzy.value, self._custom_value(extension, 'x_misp_impfuzzy', room))
        self.assertEqual(internal.type, 'filename')
        self.assertEqual(internal.object_relation, 'internal-filename')
        self.assertEqual(internal.value, self._custom_value(extension, 'x_misp_internal_filename', room))
        self.assertEqual(lang_id.type, 'text')
        self.assertEqual(lang_id.object_relation, 'lang-id')
        self.assertEqual(lang_id.value, self._custom_value(extension, 'x_misp_lang_id', room))
        self.assertEqual(legal.type, 'text')
        self.assertEqual(legal.object_relation, 'legal-copyright')
        self.assertEqual(legal.value, self._custom_value(extension, 'x_misp_legal_copyright', room))
        self.assertEqual(original.type, 'filename')
        self.assertEqual(original.object_relation, 'original-filename')
        self.assertEqual(original.value, self._custom_value(extension, 'x_misp_original_filename', room))
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'product-name')
        self.assertEqual(name.value, self._custom_value(extension, 'x_misp_product_name', room))
        self.assertEqual(product_version.type, 'text')
        self.assertEqual(product_version.object_relation, 'product-version')
        self.assertEqual(product_version.value, self._custom_value(extension, 'x_misp_product_version', room))
        self.assertEqual(len(section_attributes), 8)
        entropy, name, size, md5, sha1, sha256, sha512, ssdeep = section_attributes
        section = extension.sections[0]
        self.assertEqual(entropy.type, 'float')
        self.assertEqual(entropy.object_relation, 'entropy')
        self.assertEqual(entropy.value, section.entropy)
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, section.name)
        self.assertEqual(size.type, 'size-in-bytes')
        self.assertEqual(size.object_relation, 'size-in-bytes')
        self.assertEqual(size.value, section.size)
        self.assertEqual(md5.type, 'md5')
        self.assertEqual(md5.object_relation, 'md5')
        self.assertEqual(md5.value, section.hashes['MD5'])
        self.assertEqual(sha1.type, 'sha1')
        self.assertEqual(sha1.object_relation, 'sha1')
        self.assertEqual(sha1.value, section.hashes['SHA-1'])
        self.assertEqual(sha256.type, 'sha256')
        self.assertEqual(sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, section.hashes['SHA-256'])
        self.assertEqual(sha512.type, 'sha512')
        self.assertEqual(sha512.object_relation, 'sha512')
        self.assertEqual(sha512.value, section.hashes['SHA-512'])
        self.assertEqual(ssdeep.type, 'ssdeep')
        self.assertEqual(ssdeep.object_relation, 'ssdeep')
        feature = 'SSDEEP' if 'SSDEEP' in section.hashes else 'ssdeep'
        self.assertEqual(ssdeep.value, section.hashes[feature])

    def _check_directory_indicator_object(self, attributes, indicator):
        path, path_enc, ctime, mtime, atime = attributes
        _path, _path_enc, _ctime, _mtime, _atime = (
            self._get_pattern_value(part)
            for part in indicator.pattern[1:-1].split(' AND ')
        )
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        self.assertEqual(path.type, 'text')
        self.assertEqual(path.object_relation, 'path')
        self.assertEqual(path.value, _path)
        self._check_object_attribute_uuid(path, indicator.id, _path)
        self.assertEqual(path_enc.type, 'text')
        self.assertEqual(path_enc.object_relation, 'path-encoding')
        self.assertEqual(path_enc.value, _path_enc)
        self._check_object_attribute_uuid(path_enc, indicator.id, _path_enc)
        self.assertEqual(ctime.type, 'datetime')
        self.assertEqual(ctime.object_relation, 'creation-time')
        self.assertEqual(ctime.value, self._datetime_from_str(_ctime))
        self._check_object_attribute_uuid(ctime, indicator.id, _ctime)
        self.assertEqual(mtime.type, 'datetime')
        self.assertEqual(mtime.object_relation, 'modification-time')
        self.assertEqual(mtime.value, self._datetime_from_str(_mtime))
        self._check_object_attribute_uuid(mtime, indicator.id, _mtime)
        self.assertEqual(atime.type, 'datetime')
        self.assertEqual(atime.object_relation, 'access-time')
        self.assertEqual(atime.value, self._datetime_from_str(_atime))
        self._check_object_attribute_uuid(atime, indicator.id, _atime)

    def _check_directory_observable_object(
            self, attributes, observed_data, observable, indicator):
        atime, ctime, mtime, path, path_enc = attributes
        object_id = observed_data.id
        self.assertEqual(atime.type, 'datetime')
        self.assertEqual(atime.object_relation, 'access-time')
        self.assertEqual(
            atime.value, observable.get('atime', observable.get('accessed'))
        )
        self.assertFalse(atime.to_ids)
        self._check_object_attribute_uuid(atime, object_id)
        self.assertEqual(ctime.type, 'datetime')
        self.assertEqual(ctime.object_relation, 'creation-time')
        self.assertEqual(
            ctime.value, observable.get('ctime', observable.get('created'))
        )
        self.assertFalse(ctime.to_ids)
        self._check_object_attribute_uuid(ctime, object_id)
        self.assertEqual(mtime.type, 'datetime')
        self.assertEqual(mtime.object_relation, 'modification-time')
        self.assertEqual(
            mtime.value, observable.get('mtime', observable.get('modified'))
        )
        self.assertFalse(mtime.to_ids)
        self._check_object_attribute_uuid(mtime, object_id)
        self.assertEqual(path.type, 'text')
        self.assertEqual(path.object_relation, 'path')
        self.assertEqual(path.value, observable.path)
        self.assertTrue(path.to_ids)
        self._check_object_attribute_uuid(path, f'{indicator.id} - {object_id}')
        self.assertEqual(path_enc.type, 'text')
        self.assertEqual(path_enc.object_relation, 'path-encoding')
        self.assertEqual(path_enc.value, observable.path_enc)
        self.assertFalse(path_enc.to_ids)
        self._check_object_attribute_uuid(path_enc, object_id)

    def _check_artifact_url_indicator_object(self, attributes, indicator):
        md5, sha256, url = attributes
        _md5, _sha256, _url = (
            self._get_pattern_value(part)
            for part in indicator.pattern[1:-1].split(' AND ')
        )
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        self.assertEqual(md5.type, 'md5')
        self.assertEqual(md5.object_relation, 'md5')
        self.assertEqual(md5.value, _md5)
        self._check_object_attribute_uuid(md5, indicator.id, _md5)
        self.assertEqual(sha256.type, 'sha256')
        self.assertEqual(sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, _sha256)
        self._check_object_attribute_uuid(sha256, indicator.id, _sha256)
        self.assertEqual(url.type, 'url')
        self.assertEqual(url.object_relation, 'url')
        self.assertEqual(url.value, _url)
        self._check_object_attribute_uuid(url, indicator.id, _url)

    def _check_artifact_url_observable_object(
            self, attributes, observed_data, observable, indicator):
        md5, sha256, mime_type, url = attributes
        object_id = observed_data.id
        self.assertEqual(md5.type, 'md5')
        self.assertEqual(md5.object_relation, 'md5')
        self.assertEqual(md5.value, observable.hashes['MD5'])
        self.assertTrue(md5.to_ids)
        self._check_object_attribute_uuid(md5, f'{indicator.id} - {object_id}')
        self.assertEqual(sha256.type, 'sha256')
        self.assertEqual(sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, observable.hashes['SHA-256'])
        self.assertFalse(sha256.to_ids)
        self._check_object_attribute_uuid(sha256, object_id)
        self.assertEqual(mime_type.type, 'mime-type')
        self.assertEqual(mime_type.object_relation, 'mime_type')
        self.assertEqual(mime_type.value, observable.mime_type)
        self.assertFalse(mime_type.to_ids)
        self._check_object_attribute_uuid(mime_type, object_id)
        self.assertEqual(url.type, 'url')
        self.assertEqual(url.object_relation, 'url')
        self.assertEqual(url.value, observable.url)
        self.assertFalse(url.to_ids)
        self._check_object_attribute_uuid(url, object_id)

    def _check_artifact_payload_indicator_object(self, attributes, indicator):
        md5, sha256 = attributes
        _md5, _sha256 = (
            self._get_pattern_value(part)
            for part in indicator.pattern[1:-1].split(' AND ')
        )
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        self.assertEqual(md5.type, 'md5')
        self.assertEqual(md5.object_relation, 'md5')
        self.assertEqual(md5.value, _md5)
        self._check_object_attribute_uuid(md5, indicator.id, _md5)
        self.assertEqual(sha256.type, 'sha256')
        self.assertEqual(sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, _sha256)
        self._check_object_attribute_uuid(sha256, indicator.id, _sha256)

    def _check_artifact_payload_observable_object(
            self, attributes, observed_data, observable, indicator):
        # STIX 2.0 Artifact has no encryption_algorithm/decryption_key.
        has_encryption = hasattr(observable, 'encryption_algorithm')
        payload_bin, md5, sha256 = attributes[:3]
        mime_type = attributes[-1]
        object_id = observed_data.id
        self.assertEqual(payload_bin.type, 'attachment')
        self.assertEqual(payload_bin.object_relation, 'payload_bin')
        self.assertEqual(
            payload_bin.value,
            getattr(observable, 'id', object_id).split('--')[1]
        )
        self.assertEqual(
            self._get_data_value(payload_bin.data), observable.payload_bin
        )
        self.assertFalse(payload_bin.to_ids)
        self._check_object_attribute_uuid(payload_bin, object_id)
        self.assertEqual(md5.type, 'md5')
        self.assertEqual(md5.object_relation, 'md5')
        self.assertEqual(md5.value, observable.hashes['MD5'])
        self.assertTrue(md5.to_ids)
        self._check_object_attribute_uuid(md5, f'{indicator.id} - {object_id}')
        self.assertEqual(sha256.type, 'sha256')
        self.assertEqual(sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, observable.hashes['SHA-256'])
        self.assertFalse(sha256.to_ids)
        self._check_object_attribute_uuid(sha256, object_id)
        if has_encryption:
            decryption_key, encryption_algorithm = attributes[3:5]
            self.assertEqual(decryption_key.type, 'text')
            self.assertEqual(decryption_key.object_relation, 'decryption_key')
            self.assertEqual(decryption_key.value, observable.decryption_key)
            self.assertFalse(decryption_key.to_ids)
            self._check_object_attribute_uuid(decryption_key, object_id)
            self.assertEqual(encryption_algorithm.type, 'text')
            self.assertEqual(
                encryption_algorithm.object_relation, 'encryption_algorithm'
            )
            self.assertEqual(
                encryption_algorithm.value, observable.encryption_algorithm
            )
            self.assertFalse(encryption_algorithm.to_ids)
            self._check_object_attribute_uuid(encryption_algorithm, object_id)
        self.assertEqual(mime_type.type, 'mime-type')
        self.assertEqual(mime_type.object_relation, 'mime_type')
        self.assertEqual(mime_type.value, observable.mime_type)
        self.assertFalse(mime_type.to_ids)
        self._check_object_attribute_uuid(mime_type, object_id)

    def _check_registry_key_value_indicator_object(self, attributes, indicator):
        data, data_type, name = attributes
        _data, _data_type, _name = (
            self._get_pattern_value(part)
            for part in indicator.pattern[1:-1].split(' AND ')
        )
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        self.assertEqual(data.type, 'text')
        self.assertEqual(data.object_relation, 'data')
        self.assertEqual(data.value, _data)
        self._check_object_attribute_uuid(data, indicator.id, _data)
        self.assertEqual(data_type.type, 'text')
        self.assertEqual(data_type.object_relation, 'data-type')
        self.assertEqual(data_type.value, _data_type)
        self._check_object_attribute_uuid(data_type, indicator.id, _data_type)
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, _name)
        self._check_object_attribute_uuid(name, indicator.id, _name)

    def _check_registry_key_value_observable_object(
            self, attributes, observed_data, observable, indicator):
        data, data_type, name = attributes
        object_id = observed_data.id
        registry_value = observable['values'][0]
        self.assertEqual(data.type, 'text')
        self.assertEqual(data.object_relation, 'data')
        self.assertEqual(data.value, registry_value['data'])
        self.assertTrue(data.to_ids)
        self._check_object_attribute_uuid(data, f'{indicator.id} - {object_id}')
        self.assertEqual(data_type.type, 'text')
        self.assertEqual(data_type.object_relation, 'data-type')
        self.assertEqual(data_type.value, registry_value['data_type'])
        self.assertFalse(data_type.to_ids)
        self._check_object_attribute_uuid(data_type, object_id)
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, registry_value['name'])
        self.assertFalse(name.to_ids)
        self._check_object_attribute_uuid(name, object_id)

    def _import_object_attributes(self, bundle, name=None) -> set:
        # The attributes of the one MISP object the bundle yields - or of the
        # one carrying `name`, when the event holds others alongside
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        misp_objects = [
            misp_object for misp_object in self.parser.misp_event.objects
            if name is None or misp_object.name == name
        ]
        self.assertEqual(len(misp_objects), 1)
        return {
            (attribute.type, attribute.object_relation, str(attribute.value))
            for attribute in misp_objects[0].attributes
        }

    _HASHLOOKUP_FIELDS = (
        ('filename', 'FileName'), ('size-in-bytes', 'FileSize'),
        ('md5', 'MD5'), ('sha1', 'SHA-1'), ('sha256', 'SHA-256'),
        ('ssdeep', 'SSDEEP'), ('tlsh', 'TLSH'),
        ('text', 'KnownMalicious'), ('text', 'PackageName'),
        ('text', 'PackageVersion'), ('text', 'PackageRelease'),
        ('text', 'PackageArch'), ('text', 'PackageDescription'),
        ('text', 'PackageMaintainer'), ('text', 'source')
    )

    def _check_hashlookup_indicator_object(self, attributes, indicator):
        pattern = indicator.pattern[1:-1].split(' AND ')
        self.assertEqual(len(attributes), len(pattern))
        for attribute, (attribute_type, relation), pattern_part in zip(
                attributes, self._HASHLOOKUP_FIELDS, pattern):
            value = self._get_pattern_value(pattern_part)
            self.assertEqual(attribute.type, attribute_type)
            self.assertEqual(attribute.object_relation, relation)
            self.assertEqual(str(attribute.value), value)
            self.assertTrue(attribute.to_ids)
            self._check_object_attribute_uuid(attribute, indicator.id, value)

    def _check_hashlookup_observable_object(
            self, attributes, observed_data, observable, indicator):
        object_id = observed_data.id
        self.assertEqual(len(attributes), len(self._HASHLOOKUP_FIELDS))
        hashes = observable.hashes
        stix_values = {
            'FileName': observable.name,
            'FileSize': observable.size,
            'MD5': hashes['MD5'],
            'SHA-1': hashes['SHA-1'],
            'SHA-256': hashes['SHA-256'],
            'SSDEEP': hashes.get('SSDEEP', hashes.get('ssdeep')),
            'TLSH': hashes['TLSH'],
            'KnownMalicious': self._custom_value(observable, 'x_misp_knownmalicious'),
            'PackageName': self._custom_value(observable, 'x_misp_packagename'),
            'PackageVersion': self._custom_value(observable, 'x_misp_packageversion'),
            'PackageRelease': self._custom_value(observable, 'x_misp_packagerelease'),
            'PackageArch': self._custom_value(observable, 'x_misp_packagearch'),
            'PackageDescription': self._custom_value(observable, 'x_misp_packagedescription'),
            'PackageMaintainer': self._custom_value(observable, 'x_misp_packagemaintainer'),
            'source': self._custom_value(observable, 'x_misp_source')
        }
        attributes_by_relation = {
            attribute.object_relation: attribute for attribute in attributes
        }
        for attribute_type, relation in self._HASHLOOKUP_FIELDS:
            attribute = attributes_by_relation[relation]
            self.assertEqual(attribute.type, attribute_type)
            self.assertEqual(str(attribute.value), str(stix_values[relation]))
            if relation in ('FileName', 'MD5'):
                self.assertTrue(attribute.to_ids)
                self._check_object_attribute_uuid(
                    attribute, f'{indicator.id} - {object_id}'
                )
            else:
                self.assertFalse(attribute.to_ids)
                self._check_object_attribute_uuid(attribute, object_id)

    def _check_file_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 9)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        md5, sha1, sha256, filename, encoding, size_in_bytes, _path, malware_sample, attachment = attributes
        MD5, SHA1, SHA256, name, name_enc, size, path_ref, ms_payload, ms_filename, ms_md5, a_payload, a_filename = pattern
        self.assertEqual(md5.type, 'md5')
        self.assertEqual(md5.object_relation, 'md5')
        self.assertEqual(md5.value, self._get_pattern_value(MD5))
        self.assertEqual(sha1.type, 'sha1')
        self.assertEqual(sha1.object_relation, 'sha1')
        self.assertEqual(sha1.value, self._get_pattern_value(SHA1))
        self.assertEqual(sha256.type, 'sha256')
        self.assertEqual(sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, self._get_pattern_value(SHA256))
        self.assertEqual(filename.type, 'filename')
        self.assertEqual(filename.object_relation, 'filename')
        self.assertEqual(filename.value, self._get_pattern_value(name))
        self.assertEqual(encoding.type, 'text')
        self.assertEqual(encoding.object_relation, 'file-encoding')
        self.assertEqual(encoding.value, self._get_pattern_value(name_enc))
        self.assertEqual(size_in_bytes.type, 'size-in-bytes')
        self.assertEqual(size_in_bytes.object_relation, 'size-in-bytes')
        self.assertEqual(size_in_bytes.value, self._get_pattern_value(size))
        self.assertEqual(_path.type, 'text')
        self.assertEqual(_path.object_relation, 'path')
        self.assertEqual(_path.value, self._get_pattern_value(path_ref))
        self.assertEqual(malware_sample.type, 'malware-sample')
        self.assertEqual(malware_sample.object_relation, 'malware-sample')
        filename_value = self._get_pattern_value(ms_filename)
        md5_value = self._get_pattern_value(ms_md5)
        self.assertEqual(malware_sample.value, f'{filename_value}|{md5_value}')
        self.assertEqual(
            self._get_data_value(malware_sample.data),
            self._get_pattern_value(ms_payload)
        )
        self.assertEqual(attachment.type, 'attachment')
        self.assertEqual(attachment.object_relation, 'attachment')
        self.assertEqual(attachment.value, self._get_pattern_value(a_filename)[:-2])
        self.assertEqual(
            self._get_data_value(attachment.data),
            self._get_pattern_value(a_payload)
        )

    def _check_file_observable_object(self, attributes, observables, pattern):
        self.assertEqual(len(attributes), 11)
        self._check_attributes_ids_flag('file', pattern, *attributes)
        (md5, sha1, sha256, creation_time, modification_time, filename,
         encoding, size_in_bytes, attachment, _path, malware_sample) = attributes
        file_object, directory, artifact = observables.values()
        self.assertEqual(md5.type, 'md5')
        self.assertEqual(md5.object_relation, 'md5')
        self.assertEqual(md5.value, file_object.hashes['MD5'])
        self.assertEqual(sha1.type, 'sha1')
        self.assertEqual(sha1.object_relation, 'sha1')
        self.assertEqual(sha1.value, file_object.hashes['SHA-1'])
        self.assertEqual(sha256.type, 'sha256')
        self.assertEqual(sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, file_object.hashes['SHA-256'])
        self.assertEqual(creation_time.type, 'datetime')
        self.assertEqual(creation_time.object_relation, 'creation-time')
        self.assertEqual(modification_time.type, 'datetime')
        self.assertEqual(modification_time.object_relation, 'modification-time')
        self.assertEqual(filename.type, 'filename')
        self.assertEqual(filename.object_relation, 'filename')
        self.assertEqual(filename.value, file_object.name)
        self.assertEqual(encoding.type, 'text')
        self.assertEqual(encoding.object_relation, 'file-encoding')
        self.assertEqual(encoding.value, file_object.name_enc)
        self.assertEqual(size_in_bytes.type, 'size-in-bytes')
        self.assertEqual(size_in_bytes.object_relation, 'size-in-bytes')
        self.assertEqual(size_in_bytes.value, file_object.size)
        self.assertEqual(attachment.type, 'attachment')
        self.assertEqual(attachment.object_relation, 'attachment')
        self.assertEqual(
            attachment.value, self._custom_value(file_object, 'x_misp_attachment')['value']
        )
        self.assertEqual(
            self._get_data_value(attachment.data),
            self._custom_value(file_object, 'x_misp_attachment')['data']
        )
        self.assertEqual(_path.type, 'text')
        self.assertEqual(_path.object_relation, 'path')
        self.assertEqual(_path.value, directory.path)
        self.assertEqual(malware_sample.type, 'malware-sample')
        self.assertEqual(malware_sample.object_relation, 'malware-sample')
        self.assertEqual(
            malware_sample.value,
            f"{self._custom_value(artifact, 'x_misp_filename')}|{artifact.hashes['MD5']}"
        )
        self.assertEqual(self._get_data_value(malware_sample.data), artifact.payload_bin)
        return creation_time.value, modification_time.value

    def _check_github_user_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 5)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        user_id, display_name, account_login, organisation, *image_pattern = pattern[1:-1].split(' AND ')[1:]
        id_attribute, fullname, username, organisation_attribute, profile_image = attributes
        self.assertEqual(id_attribute.type, 'text')
        self.assertEqual(id_attribute.object_relation, 'id')
        self.assertEqual(id_attribute.value, self._get_pattern_value(user_id))
        self.assertEqual(fullname.type, 'text')
        self.assertEqual(fullname.object_relation, 'user-fullname')
        self.assertEqual(fullname.value, self._get_pattern_value(display_name))
        self.assertEqual(username.type, 'github-username')
        self.assertEqual(username.object_relation, 'username')
        self.assertEqual(username.value, self._get_pattern_value(account_login))
        self.assertEqual(organisation_attribute.type, 'github-organisation')
        self.assertEqual(organisation_attribute.object_relation, 'organisation')
        self.assertEqual(organisation_attribute.value, self._get_pattern_value(organisation))
        self.assertEqual(profile_image.type, 'attachment')
        self.assertEqual(profile_image.object_relation, 'profile-image')
        image_data, image_value = image_pattern
        self.assertEqual(profile_image.value, self._get_pattern_value(image_value))
        self.assertEqual(
            self._get_data_value(profile_image.data),
            self._get_pattern_value(image_data)
        )

    def _check_github_user_observable_object(self, attributes, observable, pattern):
        self.assertEqual(len(attributes), 5)
        self._check_attributes_ids_flag('user-account', pattern, *attributes)
        id_attribute, username, fullname, organisation_attribute, profile_image = attributes
        self.assertEqual(id_attribute.type, 'text')
        self.assertEqual(id_attribute.object_relation, 'id')
        self.assertEqual(id_attribute.value, observable.user_id)
        self.assertEqual(username.type, 'github-username')
        self.assertEqual(username.object_relation, 'username')
        self.assertEqual(username.value, observable.account_login)
        self.assertEqual(fullname.type, 'text')
        self.assertEqual(fullname.object_relation, 'user-fullname')
        self.assertEqual(fullname.value, observable.display_name)
        self.assertEqual(organisation_attribute.type, 'github-organisation')
        self.assertEqual(organisation_attribute.object_relation, 'organisation')
        self.assertEqual(
            organisation_attribute.value, self._custom_value(observable, 'x_misp_organisation')
        )
        self.assertEqual(profile_image.type, 'attachment')
        self.assertEqual(profile_image.object_relation, 'profile-image')
        self.assertEqual(
            profile_image.value, self._custom_value(observable, 'x_misp_profile_image')['value']
        )
        self.assertEqual(
            self._get_data_value(profile_image.data),
            self._custom_value(observable, 'x_misp_profile_image')['data']
        )

    def _check_gitlab_user_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 3)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        user_id, display_name, account_login = pattern[1:-1].split(' AND ')[1:]
        id_attribute, name, username = attributes
        self.assertEqual(id_attribute.type, 'text')
        self.assertEqual(id_attribute.object_relation, 'id')
        self.assertEqual(id_attribute.value, self._get_pattern_value(user_id))
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, self._get_pattern_value(display_name))
        self.assertEqual(username.type, 'text')
        self.assertEqual(username.object_relation, 'username')
        self.assertEqual(username.value, self._get_pattern_value(account_login))

    def _check_gitlab_user_observable_object(self, attributes, observable, pattern):
        self.assertEqual(len(attributes), 3)
        self._check_attributes_ids_flag('user-account', pattern, *attributes)
        user_id, name, username = attributes
        self.assertEqual(user_id.type, 'text')
        self.assertEqual(user_id.object_relation, 'id')
        self.assertEqual(user_id.value, observable.user_id)
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, observable.display_name)
        self.assertEqual(username.type, 'text')
        self.assertEqual(username.object_relation, 'username')
        self.assertEqual(username.value, observable.account_login)

    def _check_http_request_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 8)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        *_, request_method, request_uri, request_url, header_content_type, header_user_agent = pattern[1:-1].split(' AND ')
        ip_src, ip_dst, host, method, content_type, user_agent, uri, url = attributes
        # The values of the referenced addresses and domain, without the
        # parenthesis closing their group
        self.assertEqual(ip_src.type, 'ip-src')
        self.assertEqual(ip_src.object_relation, 'ip-src')
        self.assertEqual(ip_src.value, '8.8.8.8')
        self.assertEqual(ip_dst.type, 'ip-dst')
        self.assertEqual(ip_dst.object_relation, 'ip-dst')
        self.assertEqual(ip_dst.value, '149.13.33.14')
        self.assertEqual(host.type, 'hostname')
        self.assertEqual(host.object_relation, 'host')
        self.assertEqual(host.value, 'circl.lu')
        self.assertEqual(method.type, 'http-method')
        self.assertEqual(method.object_relation, 'method')
        self.assertEqual(method.value, self._get_pattern_value(request_method))
        self.assertEqual(content_type.type, 'other')
        self.assertEqual(content_type.object_relation, 'content-type')
        self.assertEqual(content_type.value, self._get_pattern_value(header_content_type))
        self.assertEqual(user_agent.type, 'text')
        self.assertEqual(user_agent.object_relation, 'user-agent')
        self.assertEqual(user_agent.value, self._get_pattern_value(header_user_agent))
        self.assertEqual(uri.type, 'uri')
        self.assertEqual(uri.object_relation, 'uri')
        self.assertEqual(uri.value, self._get_pattern_value(request_uri))
        self.assertEqual(url.type, 'url')
        self.assertEqual(url.object_relation, 'url')
        self.assertEqual(url.value, self._get_pattern_value(request_url))

    def _check_http_request_observable_object(self, attributes, observables, pattern):
        self.assertEqual(len(attributes), 8)
        self._check_attributes_ids_flag('network-traffic', pattern, *attributes)
        network_traffic, address1, address2, domain_name = observables.values()
        url, ip_src, ip_dst, method, uri, content_type, user_agent, host = attributes
        self.assertEqual(ip_src.type, 'ip-src')
        self.assertEqual(ip_src.object_relation, 'ip-src')
        self.assertEqual(ip_src.value, address1.value)
        self.assertEqual(ip_dst.type, 'ip-dst')
        self.assertEqual(ip_dst.object_relation, 'ip-dst')
        self.assertEqual(ip_dst.value, address2.value)
        self.assertEqual(url.type, 'url')
        self.assertEqual(url.object_relation, 'url')
        self.assertEqual(url.value, self._custom_value(network_traffic, 'x_misp_url'))
        extension = network_traffic.extensions['http-request-ext']
        self.assertEqual(method.type, 'http-method')
        self.assertEqual(method.object_relation, 'method')
        self.assertEqual(method.value, extension.request_method)
        self.assertEqual(uri.type, 'uri')
        self.assertEqual(uri.object_relation, 'uri')
        self.assertEqual(uri.value, extension.request_value)
        self.assertEqual(content_type.type, 'other')
        self.assertEqual(content_type.object_relation, 'content-type')
        self.assertEqual(content_type.value, extension.request_header['Content-Type'])
        self.assertEqual(user_agent.type, 'text')
        self.assertEqual(user_agent.object_relation, 'user-agent')
        self.assertEqual(user_agent.value, extension.request_header['User-Agent'])
        self.assertEqual(host.type, 'hostname')
        self.assertEqual(host.object_relation, 'host')
        self.assertEqual(host.value, domain_name.value)

    def _check_identity_object(self, misp_object, identity):
        self.assertEqual(misp_object.uuid, identity.id.split('--')[1])
        self.assertEqual(misp_object.name, 'identity')
        self._assert_multiple_equal(
            misp_object.timestamp, identity.created, identity.modified
        )
        self._check_object_labels(misp_object, identity.labels)
        name, description, contact, identity_class, roles = misp_object.attributes
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, identity.name)
        self.assertEqual(description.object_relation, 'description')
        self.assertEqual(description.value, identity.description)
        self.assertEqual(contact.object_relation, 'contact_information')
        self.assertEqual(contact.value, identity.contact_information)
        self.assertEqual(identity_class.object_relation, 'identity_class')
        self.assertEqual(identity_class.value, identity.identity_class)
        return roles

    def _check_image_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 4)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        name, payload_bin, _, x_misp_filename, x_misp_url, x_misp_image_text = pattern[1:-1].split(' AND ')
        filename, url, image_text, attachment = attributes
        self.assertEqual(filename.type, 'filename')
        self.assertEqual(filename.object_relation, 'filename')
        self.assertEqual(filename.value, self._get_pattern_value(name))
        self.assertEqual(url.type, 'url')
        self.assertEqual(url.object_relation, 'url')
        self.assertEqual(url.value, self._get_pattern_value(x_misp_url))
        self.assertEqual(image_text.type, 'text')
        self.assertEqual(image_text.object_relation, 'image-text')
        self.assertEqual(image_text.value, self._get_pattern_value(x_misp_image_text))
        self.assertEqual(attachment.type, 'attachment')
        self.assertEqual(attachment.object_relation, 'attachment')
        self.assertEqual(attachment.value, self._get_pattern_value(x_misp_filename))
        self.assertEqual(
            self._get_data_value(attachment.data),
            self._get_pattern_value(payload_bin)
        )

    def _check_image_observable_object(self, attributes, observables, pattern):
        self.assertEqual(len(attributes), 4)
        self._check_attributes_ids_flag('file', pattern, *attributes)
        file_object, artifact = observables.values()
        filename, image_text, attachment, url = attributes
        self.assertEqual(filename.type, 'filename')
        self.assertEqual(filename.object_relation, 'filename')
        self.assertEqual(filename.value, file_object.name)
        self.assertEqual(image_text.type, 'text')
        self.assertEqual(image_text.object_relation, 'image-text')
        self.assertEqual(image_text.value, self._custom_value(file_object, 'x_misp_image_text'))
        self.assertEqual(attachment.type, 'attachment')
        self.assertEqual(attachment.object_relation, 'attachment')
        self.assertEqual(attachment.value, self._custom_value(artifact, 'x_misp_filename'))
        self.assertEqual(self._get_data_value(attachment.data), artifact.payload_bin)
        self.assertEqual(url.type, 'url')
        self.assertEqual(url.object_relation, 'url')
        self.assertEqual(url.value, self._custom_value(artifact, 'x_misp_url'))

    def _check_indicator_object(self, misp_object, indicator):
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        self._check_object_labels(misp_object, indicator.labels)
        return indicator.pattern

    def _check_intrusion_set_object(self, misp_object, intrusion_set):
        self.assertEqual(misp_object.uuid, intrusion_set.id.split('--')[1])
        self.assertEqual(misp_object.name, intrusion_set.type)
        self._assert_multiple_equal(
            misp_object.timestamp, intrusion_set.created, intrusion_set.modified
        )
        self._check_object_labels(misp_object, intrusion_set.labels)
        name, description, alias, first_seen, *goals, last_seen, level, primary, secondary = misp_object.attributes
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, intrusion_set.name)
        self.assertEqual(description.object_relation, 'description')
        self.assertEqual(description.value, intrusion_set.description)
        self.assertEqual(alias.object_relation, 'aliases')
        self.assertEqual(alias.value, intrusion_set.aliases[0])
        self.assertEqual(first_seen.object_relation, 'first_seen')
        self.assertEqual(first_seen.value, intrusion_set.first_seen)
        for n, goal in enumerate(goals):
            self.assertEqual(goal.object_relation, 'goals')
            self.assertEqual(goal.value, intrusion_set.goals[n])
        self.assertEqual(last_seen.object_relation, 'last_seen')
        self.assertEqual(last_seen.value, intrusion_set.last_seen)
        self.assertEqual(level.object_relation, 'resource_level')
        self.assertEqual(level.value, intrusion_set.resource_level)
        self.assertEqual(primary.object_relation, 'primary-motivation')
        self.assertEqual(primary.value, intrusion_set.primary_motivation)
        self.assertEqual(secondary.object_relation, 'secondary-motivation')
        self.assertEqual(secondary.value, intrusion_set.secondary_motivations[0])

    def _check_ip_port_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 4)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        _, ip_ref, _, domain_ref, dst_port, start = pattern[1:-1].split(' AND ')
        ip_dst, domain, port, first_seen = attributes
        self.assertEqual(ip_dst.type, 'ip-dst')
        self.assertEqual(ip_dst.object_relation, 'ip-dst')
        self.assertEqual(ip_dst.value, self._get_pattern_value(ip_ref[:-1]))
        self.assertEqual(domain.type, 'domain')
        self.assertEqual(domain.object_relation, 'domain')
        self.assertEqual(domain.value, self._get_pattern_value(domain_ref[:-1]))
        self.assertEqual(port.type, 'port')
        self.assertEqual(port.object_relation, 'dst-port')
        self.assertEqual(port.value, self._get_pattern_value(dst_port))
        self.assertEqual(first_seen.type, 'datetime')
        self.assertEqual(first_seen.object_relation, 'first-seen')
        self.assertEqual(
            first_seen.value,
            self._datetime_from_str(self._get_pattern_value(start))
        )

    def _check_ip_port_observable_object(self, attributes, observables, pattern):
        self.assertEqual(len(attributes), 4)
        self._check_attributes_ids_flag('network-traffic', pattern, *attributes)
        ip_dst, port, first_seen, domain = attributes
        network_traffic, address = observables.values()
        self.assertEqual(ip_dst.type, 'ip-dst')
        self.assertEqual(ip_dst.object_relation, 'ip-dst')
        self.assertEqual(ip_dst.value, address.value)
        self.assertEqual(port.type, 'port')
        self.assertEqual(port.object_relation, 'dst-port')
        self.assertEqual(port.value, network_traffic.dst_port)
        self.assertEqual(first_seen.type, 'datetime')
        self.assertEqual(first_seen.object_relation, 'first-seen')
        self.assertEqual(first_seen.value, network_traffic.start)
        self.assertEqual(domain.type, 'domain')
        self.assertEqual(domain.object_relation, 'domain')
        self.assertEqual(domain.value, self._custom_value(network_traffic, 'x_misp_domain'))

    def _check_legal_entity_object(self, misp_object, identity):
        self.assertEqual(misp_object.uuid, identity.id.split('--')[1])
        self.assertEqual(misp_object.name, 'legal-entity')
        self._assert_multiple_equal(
            misp_object.timestamp, identity.created, identity.modified
        )
        self._check_object_labels(misp_object, identity.labels)
        # The logo is a custom property the object template restores along
        # with the other ones, ahead of the contact information
        name, description, business, registration_number, logo, phone, website = misp_object.attributes
        self.assertEqual(name.value, identity.name)
        self.assertEqual(description.value, identity.description)
        self.assertEqual([business.value], identity.sectors)
        phone_info, website_info = identity.contact_information.split(' / ')
        self.assertEqual(phone_info, f"{phone.object_relation}: {phone.value}")
        self.assertEqual(website_info, f"{website.object_relation}: {website.value}")
        self.assertEqual(
            registration_number.value,
            self._custom_value(identity, 'x_misp_registration_number')
        )
        self.assertEqual(logo.type, 'attachment')
        self.assertEqual(logo.object_relation, 'logo')
        logo_value = self._custom_value(identity, 'x_misp_logo')
        self.assertEqual(logo.value, logo_value['value'])
        self.assertEqual(self._get_data_value(logo.data), logo_value['data'])
        self._check_object_attribute_uuid(logo, identity.id)

    def _check_lnk_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 10)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        atime, ctime,  mtime, name, dir_ref, MD5, SHA1, SHA256, payload_bin, x_misp_filename, content_md5, size = pattern
        filename, path, md5, sha1, sha256, size_in_bytes, creation_time, modification_time, access_time, malware_sample = attributes
        self.assertEqual(filename.type, 'filename')
        self.assertEqual(filename.object_relation, 'filename')
        self.assertEqual(filename.value, self._get_pattern_value(name))
        self.assertEqual(path.type, 'text')
        self.assertEqual(path.object_relation, 'path')
        self.assertEqual(path.value, self._get_pattern_value(dir_ref))
        self.assertEqual(md5.type, 'md5')
        self.assertEqual(md5.object_relation, 'md5')
        self.assertEqual(md5.value, self._get_pattern_value(MD5))
        self.assertEqual(sha1.type, 'sha1')
        self.assertEqual(sha1.object_relation, 'sha1')
        self.assertEqual(sha1.value, self._get_pattern_value(SHA1))
        self.assertEqual(sha256.type, 'sha256')
        self.assertEqual(sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, self._get_pattern_value(SHA256))
        self.assertEqual(size_in_bytes.type, 'size-in-bytes')
        self.assertEqual(size_in_bytes.object_relation, 'size-in-bytes')
        self.assertEqual(size_in_bytes.value, self._get_pattern_value(size))
        self.assertEqual(creation_time.type, 'datetime')
        self.assertEqual(creation_time.object_relation, 'lnk-creation-time')
        self.assertEqual(
            creation_time.value,
            self._datetime_from_str(self._get_pattern_value(ctime))
        )
        self.assertEqual(modification_time.type, 'datetime')
        self.assertEqual(modification_time.object_relation, 'lnk-modification-time')
        self.assertEqual(
            modification_time.value,
            self._datetime_from_str(self._get_pattern_value(mtime))
        )
        self.assertEqual(access_time.type, 'datetime')
        self.assertEqual(access_time.object_relation, 'lnk-access-time')
        self.assertEqual(
            access_time.value,
            self._datetime_from_str(self._get_pattern_value(atime))
        )
        self.assertEqual(malware_sample.type, 'malware-sample')
        self.assertEqual(malware_sample.object_relation, 'malware-sample')
        self.assertEqual(
            malware_sample.value,
            f'{self._get_pattern_value(x_misp_filename)}|{self._get_pattern_value(content_md5)}'
        )
        self.assertEqual(
            self._get_data_value(malware_sample.data),
            self._get_pattern_value(payload_bin)
        )

    def _check_lnk_observable_object(self, attributes, observables, pattern):
        self.assertEqual(len(attributes), 10)
        self._check_attributes_ids_flag('file', pattern, *attributes)
        md5, sha1, sha256, filename, atime, ctime, mtime, size, path, malware_sample = attributes
        file_object, directory, artifact = observables.values()
        self.assertEqual(md5.type, 'md5')
        self.assertEqual(md5.object_relation, 'md5')
        self.assertEqual(md5.value, file_object.hashes['MD5'])
        self.assertEqual(sha1.type, 'sha1')
        self.assertEqual(sha1.object_relation, 'sha1')
        self.assertEqual(sha1.value, file_object.hashes['SHA-1'])
        self.assertEqual(sha256.type, 'sha256')
        self.assertEqual(sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, file_object.hashes['SHA-256'])
        self.assertEqual(filename.type, 'filename')
        self.assertEqual(filename.object_relation, 'filename')
        self.assertEqual(filename.value, file_object.name)
        self.assertEqual(size.type, 'size-in-bytes')
        self.assertEqual(size.object_relation, 'size-in-bytes')
        self.assertEqual(size.value, file_object.size)
        self.assertEqual(path.type, 'text')
        self.assertEqual(path.object_relation, 'path')
        self.assertEqual(path.value, directory.path)
        self.assertEqual(malware_sample.type, 'malware-sample')
        self.assertEqual(malware_sample.object_relation, 'malware-sample')
        self.assertEqual(
            malware_sample.value,
            f"{self._custom_value(artifact, 'x_misp_filename')}|{artifact.hashes['MD5']}"
        )
        self.assertEqual(
            self._get_data_value(malware_sample.data),
            artifact.payload_bin
        )
        return atime, ctime, mtime

    def _check_mutex_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 3)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        name, description, operating_system = attributes
        name_pattern, x_misp_description, x_misp_operating_system = pattern[1:-1].split(' AND ')
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, self._get_pattern_value(name_pattern))
        self.assertEqual(description.type, 'text')
        self.assertEqual(description.object_relation, 'description')
        self.assertEqual(description.value, self._get_pattern_value(x_misp_description))
        self.assertEqual(operating_system.type, 'text')
        self.assertEqual(operating_system.object_relation, 'operating-system')
        self.assertEqual(operating_system.value, self._get_pattern_value(x_misp_operating_system))

    def _check_mutex_observable_object(self, attributes, mutex, pattern):
        self.assertEqual(len(attributes), 3)
        self._check_attributes_ids_flag('mutex', pattern, *attributes)
        name, description, operating_system = attributes
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, mutex.name)
        self.assertEqual(description.type, 'text')
        self.assertEqual(description.object_relation, 'description')
        self.assertEqual(description.value, self._custom_value(mutex, 'x_misp_description'))
        self.assertEqual(operating_system.type, 'text')
        self.assertEqual(operating_system.object_relation, 'operating-system')
        self.assertEqual(
            operating_system.value, self._custom_value(mutex, 'x_misp_operating_system')
        )

    def _check_netflow_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 9)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        ip_src, src_as, ip_dst, dst_as, protocol, src_port, dst_port, first_seen, tcp_flags = attributes
        _, src_ref, src_number, _, dst_ref, dst_number, protocols, _src_port, _dst_port, start, flags = pattern[1:-1].split(' AND ')
        self.assertEqual(ip_src.type, 'ip-src')
        self.assertEqual(ip_src.object_relation, 'ip-src')
        self.assertEqual(ip_src.value, self._get_pattern_value(src_ref))
        self.assertEqual(src_as.type, 'AS')
        self.assertEqual(src_as.object_relation, 'src-as')
        self.assertEqual(src_as.value, self._get_pattern_value(src_number)[:-2])
        self.assertEqual(ip_dst.type, 'ip-dst')
        self.assertEqual(ip_dst.object_relation, 'ip-dst')
        self.assertEqual(ip_dst.value, self._get_pattern_value(dst_ref))
        self.assertEqual(dst_as.type, 'AS')
        self.assertEqual(dst_as.object_relation, 'dst-as')
        self.assertEqual(dst_as.value, self._get_pattern_value(dst_number)[:-2])
        self.assertEqual(protocol.type, 'text')
        self.assertEqual(protocol.object_relation, 'protocol')
        self.assertEqual(protocol.value, self._get_pattern_value(protocols).upper())
        self.assertEqual(src_port.type, 'port')
        self.assertEqual(src_port.object_relation, 'src-port')
        self.assertEqual(src_port.value, self._get_pattern_value(_src_port))
        self.assertEqual(dst_port.type, 'port')
        self.assertEqual(dst_port.object_relation, 'dst-port')
        self.assertEqual(dst_port.value, self._get_pattern_value(_dst_port))
        self.assertEqual(first_seen.type, 'datetime')
        self.assertEqual(first_seen.object_relation, 'first-packet-seen')
        self.assertEqual(
            first_seen.value,
            self._datetime_from_str(self._get_pattern_value(start))
        )
        self.assertEqual(tcp_flags.type, 'text')
        self.assertEqual(tcp_flags.object_relation, 'tcp-flags')
        self.assertEqual(tcp_flags.value, self._get_pattern_value(flags))

    def _check_netflow_observable_object(self, attributes, observables, pattern):
        self.assertEqual(len(attributes), 9)
        self._check_attributes_ids_flag('network-traffic', pattern, *attributes)
        ip_src, src_as, ip_dst, dst_as, dst_port, src_port, first_packet, tcp_flags, protocol = attributes
        network_traffic, src_address, src_AS, dst_address, dst_AS = observables.values()
        self.assertEqual(ip_src.type, 'ip-src')
        self.assertEqual(ip_src.object_relation, 'ip-src')
        self.assertEqual(ip_src.value, src_address.value)
        self.assertEqual(src_as.type, 'AS')
        self.assertEqual(src_as.object_relation, 'src-as')
        self.assertEqual(src_as.value, f'AS{src_AS.number}')
        self.assertEqual(ip_dst.type, 'ip-dst')
        self.assertEqual(ip_dst.object_relation, 'ip-dst')
        self.assertEqual(ip_dst.value, dst_address.value)
        self.assertEqual(dst_as.type, 'AS')
        self.assertEqual(dst_as.object_relation, 'dst-as')
        self.assertEqual(dst_as.value, f'AS{dst_AS.number}')
        self.assertEqual(dst_port.type, 'port')
        self.assertEqual(dst_port.object_relation, 'dst-port')
        self.assertEqual(dst_port.value, network_traffic.dst_port)
        self.assertEqual(src_port.type, 'port')
        self.assertEqual(src_port.object_relation, 'src-port')
        self.assertEqual(src_port.value, network_traffic.src_port)
        self.assertEqual(first_packet.type, 'datetime')
        self.assertEqual(first_packet.object_relation, 'first-packet-seen')
        self.assertEqual(first_packet.value, network_traffic.start)
        self.assertEqual(tcp_flags.type, 'text')
        self.assertEqual(tcp_flags.object_relation, 'tcp-flags')
        self.assertEqual(tcp_flags.value, network_traffic.extensions['tcp-ext'].src_flags_hex)
        self.assertEqual(protocol.type, 'text')
        self.assertEqual(protocol.object_relation, 'protocol')
        self.assertEqual(protocol.value, network_traffic.protocols[0].upper())

    def _check_network_connection_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 8)
        for attribute in attributes:
            if 'protocol' in attribute.object_relation:
                self.assertFalse(attribute.to_ids)
                continue
            self.assertTrue(attribute.to_ids)
        ip_src, ip_dst, hostname, dst_port, src_port, layer3, layer4, layer7 = attributes
        _, src_ref, _, dst_ref, _, domain_ref, dst_port_pattern, src_port_pattern, protocol1, protocol2, protocol3 = pattern[1:-1].split(' AND ')
        self.assertEqual(ip_src.type, 'ip-src')
        self.assertEqual(ip_src.object_relation, 'ip-src')
        self.assertEqual(ip_src.value, self._get_pattern_value(src_ref)[:-2])
        self.assertEqual(ip_dst.type, 'ip-dst')
        self.assertEqual(ip_dst.object_relation, 'ip-dst')
        self.assertEqual(ip_dst.value, self._get_pattern_value(dst_ref)[:-2])
        self.assertEqual(hostname.type, 'hostname')
        self.assertEqual(hostname.object_relation, 'hostname-dst')
        self.assertEqual(hostname.value, self._get_pattern_value(domain_ref)[:-2])
        self.assertEqual(dst_port.type, 'port')
        self.assertEqual(dst_port.object_relation, 'dst-port')
        self.assertEqual(dst_port.value, self._get_pattern_value(dst_port_pattern))
        self.assertEqual(src_port.type, 'port')
        self.assertEqual(src_port.object_relation, 'src-port')
        self.assertEqual(src_port.value, self._get_pattern_value(src_port_pattern))
        self.assertEqual(layer3.type, 'text')
        self.assertEqual(layer3.object_relation, 'layer3-protocol')
        self.assertEqual(layer3.value, self._get_pattern_value(protocol1).upper())
        self.assertEqual(layer4.type, 'text')
        self.assertEqual(layer4.object_relation, 'layer4-protocol')
        self.assertEqual(layer4.value, self._get_pattern_value(protocol2).upper())
        self.assertEqual(layer7.type, 'text')
        self.assertEqual(layer7.object_relation, 'layer7-protocol')
        self.assertEqual(layer7.value, self._get_pattern_value(protocol3).upper())

    def _check_network_connection_observable_object(
            self, attributes, observables, pattern):
        self.assertEqual(len(attributes), 8)
        self._check_attributes_ids_flag('network-traffic', pattern, *attributes)
        src_port, dst_port, hostname, ip_src, ip_dst, layer3, layer4, layer7 = attributes
        network_traffic, address1, address2 = observables.values()
        self.assertEqual(ip_src.type, 'ip-src')
        self.assertEqual(ip_src.object_relation, 'ip-src')
        self.assertEqual(ip_src.value, address1.value)
        self.assertEqual(ip_dst.type, 'ip-dst')
        self.assertEqual(ip_dst.object_relation, 'ip-dst')
        self.assertEqual(ip_dst.value, address2.value)
        self.assertEqual(dst_port.type, 'port')
        self.assertEqual(dst_port.object_relation, 'dst-port')
        self.assertEqual(dst_port.value, network_traffic.dst_port)
        self.assertEqual(src_port.type, 'port')
        self.assertEqual(src_port.object_relation, 'src-port')
        self.assertEqual(src_port.value, network_traffic.src_port)
        self.assertEqual(hostname.type, 'hostname')
        self.assertEqual(hostname.object_relation, 'hostname-dst')
        self.assertEqual(
            hostname.value, self._custom_value(network_traffic, 'x_misp_hostname_dst')
        )
        self.assertEqual(layer3.type, 'text')
        self.assertEqual(layer3.object_relation, 'layer3-protocol')
        self.assertEqual(layer3.value, network_traffic.protocols[0].upper())
        self.assertEqual(layer4.type, 'text')
        self.assertEqual(layer4.object_relation, 'layer4-protocol')
        self.assertEqual(layer4.value, network_traffic.protocols[1].upper())
        self.assertEqual(layer7.type, 'text')
        self.assertEqual(layer7.object_relation, 'layer7-protocol')
        self.assertEqual(layer7.value, network_traffic.protocols[2].upper())

    def _check_network_socket_indicator_object(
            self, attributes, pattern, indicator_id):
        self.assertEqual(len(attributes), 10)
        ip_src, ip_dst, hostname, port_dst, port_src, protocol, address_family, socket_type, listening, domain_family = attributes
        src_ref, dst_ref, domain_ref, dst_port, src_port, protocols, addressFamily, socketType, is_listening, protocolFamily = pattern
        socket_ext_id = f'{indicator_id} - socket-ext'
        ip_src_value = self._get_pattern_value(src_ref)[:-2]
        self.assertTrue(ip_src.to_ids)
        self.assertEqual(ip_src.type, 'ip-src')
        self.assertEqual(ip_src.object_relation, 'ip-src')
        self.assertEqual(ip_src.value, ip_src_value)
        self._check_object_attribute_uuid(ip_src, indicator_id, ip_src_value)
        ip_dst_value = self._get_pattern_value(dst_ref)[:-2]
        self.assertTrue(ip_dst.to_ids)
        self.assertEqual(ip_dst.type, 'ip-dst')
        self.assertEqual(ip_dst.object_relation, 'ip-dst')
        self.assertEqual(ip_dst.value, ip_dst_value)
        self._check_object_attribute_uuid(ip_dst, indicator_id, ip_dst_value)
        hostname_value = self._get_pattern_value(domain_ref)[:-2]
        self.assertTrue(hostname.to_ids)
        self.assertEqual(hostname.type, 'hostname')
        self.assertEqual(hostname.object_relation, 'hostname-dst')
        self.assertEqual(hostname.value, hostname_value)
        self._check_object_attribute_uuid(hostname, indicator_id, hostname_value)
        port_dst_value = self._get_pattern_value(dst_port)
        self.assertTrue(port_dst.to_ids)
        self.assertEqual(port_dst.type, 'port')
        self.assertEqual(port_dst.object_relation, 'dst-port')
        self.assertEqual(port_dst.value, port_dst_value)
        self._check_object_attribute_uuid(port_dst, indicator_id, port_dst_value)
        port_src_value = self._get_pattern_value(src_port)
        self.assertTrue(port_src.to_ids)
        self.assertEqual(port_src.type, 'port')
        self.assertEqual(port_src.object_relation, 'src-port')
        self.assertEqual(port_src.value, port_src_value)
        self._check_object_attribute_uuid(port_src, indicator_id, port_src_value)
        protocol_value = self._get_pattern_value(protocols).upper()
        self.assertFalse(protocol.to_ids)
        self.assertEqual(protocol.type, 'text')
        self.assertEqual(protocol.object_relation, 'protocol')
        self.assertEqual(protocol.value, protocol_value)
        self._check_object_attribute_uuid(protocol, indicator_id, protocol_value)
        address_family_value = self._get_pattern_value(addressFamily)
        self.assertTrue(address_family.to_ids)
        self.assertEqual(address_family.type, 'text')
        self.assertEqual(address_family.object_relation, 'address-family')
        self.assertEqual(address_family.value, address_family_value)
        self._check_object_attribute_uuid(
            address_family, socket_ext_id, address_family_value
        )
        socket_type_value = self._get_pattern_value(socketType)
        self.assertTrue(socket_type.to_ids)
        self.assertEqual(socket_type.type, 'text')
        self.assertEqual(socket_type.object_relation, 'socket-type')
        self.assertEqual(socket_type.value, socket_type_value)
        self._check_object_attribute_uuid(
            socket_type, socket_ext_id, socket_type_value
        )
        listening_value = is_listening.split(' = ')[0].split('_')[-1]
        self.assertFalse(listening.to_ids)
        self.assertEqual(listening.type, 'text')
        self.assertEqual(listening.object_relation, 'state')
        self.assertEqual(listening.value, listening_value)
        self._check_object_attribute_uuid(
            listening, socket_ext_id, listening_value
        )
        domain_family_value = self._get_pattern_value(protocolFamily)
        self.assertTrue(domain_family.to_ids)
        self.assertEqual(domain_family.type, 'text')
        self.assertEqual(domain_family.object_relation, 'domain-family')
        self.assertEqual(domain_family.value, domain_family_value)
        domain_family_prefix = (
            socket_ext_id if "socket-ext" in protocolFamily else indicator_id
        )
        self._check_object_attribute_uuid(
            domain_family, domain_family_prefix, domain_family_value
        )

    def _check_network_socket_observable_object(self, attributes, observables, pattern):
        self.assertEqual(len(attributes), 10 - 1) # 10 expected attributes minus the one tested separately
        self._check_attributes_ids_flag('network-traffic', pattern, *attributes)
        port_src, port_dst, hostname, ip_src, ip_dst, protocol, address_family, socket_type, listening = attributes
        network_traffic, address1, address2 = observables.values()
        self.assertEqual(ip_src.type, 'ip-src')
        self.assertEqual(ip_src.object_relation, 'ip-src')
        self.assertEqual(ip_src.value, address1.value)
        self.assertEqual(ip_dst.type, 'ip-dst')
        self.assertEqual(ip_dst.object_relation, 'ip-dst')
        self.assertEqual(ip_dst.value, address2.value)
        self.assertEqual(port_dst.type, 'port')
        self.assertEqual(port_dst.object_relation, 'dst-port')
        self.assertEqual(port_dst.value, network_traffic.dst_port)
        self.assertEqual(port_src.type, 'port')
        self.assertEqual(port_src.object_relation, 'src-port')
        self.assertEqual(port_src.value, network_traffic.src_port)
        self.assertEqual(hostname.type, 'hostname')
        self.assertEqual(hostname.object_relation, 'hostname-dst')
        self.assertEqual(
            hostname.value, self._custom_value(network_traffic, 'x_misp_hostname_dst')
        )
        self.assertEqual(protocol.type, 'text')
        self.assertEqual(protocol.object_relation, 'protocol')
        self.assertEqual(protocol.value, network_traffic.protocols[0].upper())
        socket_ext = network_traffic.extensions['socket-ext']
        self.assertEqual(address_family.type, 'text')
        self.assertEqual(address_family.object_relation, 'address-family')
        self.assertEqual(address_family.value, socket_ext.address_family)
        self.assertEqual(socket_type.type, 'text')
        self.assertEqual(socket_type.object_relation, 'socket-type')
        self.assertEqual(socket_type.value, socket_ext.socket_type)
        self.assertEqual(listening.type, 'text')
        self.assertEqual(listening.object_relation, 'state')
        self.assertEqual(listening.value, 'listening')

    def _check_network_socket_observable_object_without_address_family(
            self, attributes, observables, pattern):
        # With no address family, the export writes no `socket-ext`: the
        # socket type, the domain family and the state are MISP values
        self.assertEqual(len(attributes), 9)
        self._check_attributes_ids_flag('network-traffic', pattern, *attributes)
        (port_src, port_dst, domain_family, hostname, socket_type, state,
         ip_src, ip_dst, protocol) = attributes
        network_traffic, address1, address2 = observables.values()
        self.assertEqual(port_src.type, 'port')
        self.assertEqual(port_src.object_relation, 'src-port')
        self.assertEqual(port_src.value, network_traffic.src_port)
        self.assertEqual(port_dst.type, 'port')
        self.assertEqual(port_dst.object_relation, 'dst-port')
        self.assertEqual(port_dst.value, network_traffic.dst_port)
        self.assertEqual(domain_family.type, 'text')
        self.assertEqual(domain_family.object_relation, 'domain-family')
        self.assertEqual(
            domain_family.value,
            self._custom_value(network_traffic, 'x_misp_domain_family')
        )
        self.assertEqual(hostname.type, 'hostname')
        self.assertEqual(hostname.object_relation, 'hostname-dst')
        self.assertEqual(
            hostname.value, self._custom_value(network_traffic, 'x_misp_hostname_dst')
        )
        self.assertEqual(socket_type.type, 'text')
        self.assertEqual(socket_type.object_relation, 'socket-type')
        self.assertEqual(
            socket_type.value,
            self._custom_value(network_traffic, 'x_misp_socket_type')
        )
        self.assertEqual(state.type, 'text')
        self.assertEqual(state.object_relation, 'state')
        self.assertEqual(
            state.value, self._custom_value(network_traffic, 'x_misp_state')
        )
        self.assertEqual(ip_src.type, 'ip-src')
        self.assertEqual(ip_src.object_relation, 'ip-src')
        self.assertEqual(ip_src.value, address1.value)
        self.assertEqual(ip_dst.type, 'ip-dst')
        self.assertEqual(ip_dst.object_relation, 'ip-dst')
        self.assertEqual(ip_dst.value, address2.value)
        self.assertEqual(protocol.type, 'text')
        self.assertEqual(protocol.object_relation, 'protocol')
        self.assertEqual(protocol.value, network_traffic.protocols[0].upper())

    def _check_news_agency_object(self, misp_object, identity):
        self.assertEqual(misp_object.uuid, identity.id.split('--')[1])
        self.assertEqual(misp_object.name, 'news-agency')
        self._assert_multiple_equal(
            misp_object.timestamp, identity.created, identity.modified
        )
        self._check_object_labels(misp_object, identity.labels)
        # `x_misp_link` was never in the static table and used to be dropped
        # in silence: the object template restores it, along with the
        # attachment, ahead of the contact information
        name, attachment, link, address, email, phone = misp_object.attributes
        self.assertEqual(name.value, identity.name)
        address_info, email_info, phone_info = identity.contact_information.split(' / ')
        self.assertEqual(address_info, f'{address.object_relation}: {address.value}')
        self.assertEqual(email_info, f'{email.object_relation}: {email.value}')
        self.assertEqual(phone_info, f'{phone.object_relation}: {phone.value}')
        self.assertEqual(attachment.type, 'attachment')
        self.assertEqual(attachment.object_relation, 'attachment')
        attachment_value = self._custom_value(identity, 'x_misp_attachment')
        self.assertEqual(attachment.value, attachment_value['value'])
        self.assertEqual(
            self._get_data_value(attachment.data), attachment_value['data']
        )
        self._check_object_attribute_uuid(attachment, identity.id)
        self.assertEqual(link.type, 'link')
        self.assertEqual(link.object_relation, 'link')
        self.assertEqual(
            link.value,
            self._custom_value(identity, 'x_misp_link')
        )
        self._check_object_attribute_uuid(link, identity.id)

    def _check_organization_object(self, misp_object, identity):
        self.assertEqual(misp_object.uuid, identity.id.split('--')[1])
        self.assertEqual(misp_object.name, 'organization')
        self._assert_multiple_equal(
            misp_object.timestamp, identity.created, identity.modified
        )
        self._check_object_labels(misp_object, identity.labels)
        name, description, role, alias, address, email, phone = misp_object.attributes
        self.assertEqual(name.value, identity.name)
        self.assertEqual(description.value, identity.description)
        self.assertEqual(
            alias.value,
            self._custom_value(identity, 'x_misp_alias')
        )
        address_info, email_info, phone_info = identity.contact_information.split(' / ')
        self.assertEqual(address_info, f'{address.object_relation}: {address.value}')
        self.assertEqual(email_info, f'{email.object_relation}: {email.value}')
        self.assertEqual(phone_info, f'{phone.object_relation}: {phone.value}')
        return role

    def _check_parler_account_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 4)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        user_id, account_login, human, photo_data, photo_value = pattern[1:-1].split(' AND ')[1:]
        account_id, account_name, human_attribute, profile_photo = attributes
        self.assertEqual(account_id.type, 'text')
        self.assertEqual(account_id.object_relation, 'account-id')
        self.assertEqual(account_id.value, self._get_pattern_value(user_id))
        self.assertEqual(account_name.type, 'text')
        self.assertEqual(account_name.object_relation, 'account-name')
        self.assertEqual(account_name.value, self._get_pattern_value(account_login))
        self.assertEqual(human_attribute.type, 'boolean')
        self.assertEqual(human_attribute.object_relation, 'human')
        self.assertEqual(human_attribute.value, self._get_pattern_value(human))
        self.assertEqual(profile_photo.type, 'attachment')
        self.assertEqual(profile_photo.object_relation, 'profile-photo')
        self.assertEqual(profile_photo.value, self._get_pattern_value(photo_value))
        self.assertEqual(
            self._get_data_value(profile_photo.data),
            self._get_pattern_value(photo_data)
        )

    def _check_parler_account_observable_object(self, attributes, observable, pattern):
        self.assertEqual(len(attributes), 4)
        self._check_attributes_ids_flag('user-account', pattern, *attributes)
        account_id, account_name, human_attribute, profile_photo = attributes
        self.assertEqual(account_id.type, 'text')
        self.assertEqual(account_id.object_relation, 'account-id')
        self.assertEqual(account_id.value, observable.user_id)
        self.assertEqual(account_name.type, 'text')
        self.assertEqual(account_name.object_relation, 'account-name')
        self.assertEqual(account_name.value, observable.account_login)
        self.assertEqual(human_attribute.type, 'boolean')
        self.assertEqual(human_attribute.object_relation, 'human')
        self.assertEqual(human_attribute.value, self._custom_value(observable, 'x_misp_human'))
        self.assertEqual(profile_photo.type, 'attachment')
        self.assertEqual(profile_photo.object_relation, 'profile-photo')
        self.assertEqual(
            profile_photo.value, self._custom_value(observable, 'x_misp_profile_photo')['value']
        )
        self.assertEqual(
            self._get_data_value(profile_photo.data),
            self._custom_value(observable, 'x_misp_profile_photo')['data']
        )

    def _check_pe_indicator_object(self, attributes, pattern, indicator_id):
        self.assertEqual(len(attributes), 15)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        (entrypoint, imphash, number, pe_type, compilation, original,
         internal, description, file_version, lang_id, name,
         product_version, company, legal, impfuzzy) = attributes
        (IMPHASH, _number, _pe_type, address, _compilation, _original,
         _internal, _description, _file_version, _lang_id, _name,
         _product_version, _company, _legal, _impfuzzy) = pattern
        pe_id = f'{indicator_id} - windows-pebinary-ext'
        entrypoint_value = self._get_pattern_value(address)
        self.assertEqual(entrypoint.type, 'text')
        self.assertEqual(entrypoint.object_relation, 'entrypoint-address')
        self.assertEqual(entrypoint.value, entrypoint_value)
        self._check_object_attribute_uuid(entrypoint, pe_id, entrypoint_value)
        imphash_value = self._get_pattern_value(IMPHASH)
        self.assertEqual(imphash.type, 'imphash')
        self.assertEqual(imphash.object_relation, 'imphash')
        self.assertEqual(imphash.value, imphash_value)
        self._check_object_attribute_uuid(imphash, pe_id, imphash_value)
        number_value = self._get_pattern_value(_number)
        self.assertEqual(number.type, 'counter')
        self.assertEqual(number.object_relation, 'number-sections')
        self.assertEqual(number.value, number_value)
        self._check_object_attribute_uuid(number, pe_id, number_value)
        pe_type_value = self._get_pattern_value(_pe_type)
        self.assertEqual(pe_type.type, 'text')
        self.assertEqual(pe_type.object_relation, 'type')
        self.assertEqual(pe_type.value, pe_type_value)
        self._check_object_attribute_uuid(pe_type, pe_id, pe_type_value)
        compilation_value = self._get_pattern_value(_compilation)
        self.assertEqual(compilation.type, 'datetime')
        self.assertEqual(compilation.object_relation, 'compilation-timestamp')
        self.assertEqual(
            compilation.value, self._datetime_from_str(compilation_value)
        )
        self._check_object_attribute_uuid(compilation, pe_id, compilation_value)
        original_value = self._get_pattern_value(_original)
        self.assertEqual(original.type, 'filename')
        self.assertEqual(original.object_relation, 'original-filename')
        self.assertEqual(original.value, original_value)
        self._check_object_attribute_uuid(original, pe_id, original_value)
        internal_value = self._get_pattern_value(_internal)
        self.assertEqual(internal.type, 'filename')
        self.assertEqual(internal.object_relation, 'internal-filename')
        self.assertEqual(internal.value, internal_value)
        self._check_object_attribute_uuid(internal, pe_id, internal_value)
        description_value = self._get_pattern_value(_description)
        self.assertEqual(description.type, 'text')
        self.assertEqual(description.object_relation, 'file-description')
        self.assertEqual(description.value, description_value)
        self._check_object_attribute_uuid(description, pe_id, description_value)
        file_version_value = self._get_pattern_value(_file_version)
        self.assertEqual(file_version.type, 'text')
        self.assertEqual(file_version.object_relation, 'file-version')
        self.assertEqual(file_version.value, file_version_value)
        self._check_object_attribute_uuid(file_version, pe_id, file_version_value)
        lang_id_value = self._get_pattern_value(_lang_id)
        self.assertEqual(lang_id.type, 'text')
        self.assertEqual(lang_id.object_relation, 'lang-id')
        self.assertEqual(lang_id.value, lang_id_value)
        self._check_object_attribute_uuid(lang_id, pe_id, lang_id_value)
        name_value = self._get_pattern_value(_name)
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'product-name')
        self.assertEqual(name.value, name_value)
        self._check_object_attribute_uuid(name, pe_id, name_value)
        product_version_value = self._get_pattern_value(_product_version)
        self.assertEqual(product_version.type, 'text')
        self.assertEqual(product_version.object_relation, 'product-version')
        self.assertEqual(product_version.value, product_version_value)
        self._check_object_attribute_uuid(
            product_version, pe_id, product_version_value
        )
        company_value = self._get_pattern_value(_company)
        self.assertEqual(company.type, 'text')
        self.assertEqual(company.object_relation, 'company-name')
        self.assertEqual(company.value, company_value)
        self._check_object_attribute_uuid(company, pe_id, company_value)
        legal_value = self._get_pattern_value(_legal)
        self.assertEqual(legal.type, 'text')
        self.assertEqual(legal.object_relation, 'legal-copyright')
        self.assertEqual(legal.value, legal_value)
        self._check_object_attribute_uuid(legal, pe_id, legal_value)
        impfuzzy_value = self._get_pattern_value(_impfuzzy)
        self.assertEqual(impfuzzy.type, 'impfuzzy')
        self.assertEqual(impfuzzy.object_relation, 'impfuzzy')
        self.assertEqual(impfuzzy.value, impfuzzy_value)
        self._check_object_attribute_uuid(impfuzzy, pe_id, impfuzzy_value)

    def _check_pe_section_indicator_object(
            self, attributes, pattern, indicator_id, section_index=0):
        self.assertEqual(len(attributes), 8)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        entropy, name, size_in_bytes, md5, sha1, sha256, sha512, ssdeep = attributes
        _entropy, _name, size, MD5, SHA1, SHA256, SHA512, SSDEEP = pattern
        section_id = (
            f'{indicator_id} - windows-pebinary-ext - sections - {section_index}'
        )
        entropy_value = self._get_pattern_value(_entropy)
        self.assertEqual(entropy.type, 'float')
        self.assertEqual(entropy.object_relation, 'entropy')
        self.assertEqual(entropy.value, entropy_value)
        self._check_object_attribute_uuid(entropy, section_id, entropy_value)
        name_value = self._get_pattern_value(_name)
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, name_value)
        self._check_object_attribute_uuid(name, section_id, name_value)
        size_value = self._get_pattern_value(size)
        self.assertEqual(size_in_bytes.type, 'size-in-bytes')
        self.assertEqual(size_in_bytes.object_relation, 'size-in-bytes')
        self.assertEqual(size_in_bytes.value, size_value)
        self._check_object_attribute_uuid(size_in_bytes, section_id, size_value)
        md5_value = self._get_pattern_value(MD5)
        self.assertEqual(md5.type, 'md5')
        self.assertEqual(md5.object_relation, 'md5')
        self.assertEqual(md5.value, md5_value)
        self._check_object_attribute_uuid(md5, section_id, md5_value)
        sha1_value = self._get_pattern_value(SHA1)
        self.assertEqual(sha1.type, 'sha1')
        self.assertEqual(sha1.object_relation, 'sha1')
        self.assertEqual(sha1.value, sha1_value)
        self._check_object_attribute_uuid(sha1, section_id, sha1_value)
        sha256_value = self._get_pattern_value(SHA256)
        self.assertEqual(sha256.type, 'sha256')
        self.assertEqual(sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, sha256_value)
        self._check_object_attribute_uuid(sha256, section_id, sha256_value)
        sha512_value = self._get_pattern_value(SHA512)
        self.assertEqual(sha512.type, 'sha512')
        self.assertEqual(sha512.object_relation, 'sha512')
        self.assertEqual(sha512.value, sha512_value)
        self._check_object_attribute_uuid(sha512, section_id, sha512_value)
        ssdeep_value = self._get_pattern_value(SSDEEP)
        self.assertEqual(ssdeep.type, 'ssdeep')
        self.assertEqual(ssdeep.object_relation, 'ssdeep')
        self.assertEqual(ssdeep.value, ssdeep_value)
        self._check_object_attribute_uuid(ssdeep, section_id, ssdeep_value)

    def _check_person_object(self, misp_object, identity):
        self.assertEqual(misp_object.uuid, identity.id.split('--')[1])
        self.assertEqual(misp_object.name, 'person')
        self._assert_multiple_equal(
            misp_object.timestamp, identity.created, identity.modified
        )
        self._check_object_labels(misp_object, identity.labels)
        name, role, nationality, passport, phone = misp_object.attributes
        self.assertEqual(name.object_relation, 'full-name')
        self.assertEqual(name.value, identity.name)
        self.assertEqual(nationality.object_relation, 'nationality')
        self.assertEqual(
            nationality.value,
            self._custom_value(identity, 'x_misp_nationality')
        )
        self.assertEqual(passport.object_relation, 'passport-number')
        self.assertEqual(
            passport.value,
            self._custom_value(identity, 'x_misp_passport_number')
        )
        self.assertEqual(identity.contact_information, f'{phone.object_relation}: {phone.value}')
        return role

    def _check_process_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 10)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        name, pid, image, parent_command_line, parent_image, parent_pid, parent_name, child_pid, hidden, port = attributes
        _name, _pid, _image, _parent_command_line, _parent_image, _parent_pid, _parent_name, _child_pid, is_hidden, _port = pattern
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, self._get_pattern_value(_name))
        self.assertEqual(pid.type, 'text')
        self.assertEqual(pid.object_relation, 'pid')
        self.assertEqual(pid.value, self._get_pattern_value(_pid))
        self.assertEqual(image.type, 'filename')
        self.assertEqual(image.object_relation, 'image')
        self.assertEqual(image.value, self._get_pattern_value(_image))
        self.assertEqual(parent_command_line.type, 'text')
        self.assertEqual(parent_command_line.object_relation, 'parent-command-line')
        self.assertEqual(parent_command_line.value, self._get_pattern_value(_parent_command_line))
        self.assertEqual(parent_image.type, 'filename')
        self.assertEqual(parent_image.object_relation, 'parent-image')
        self.assertEqual(parent_image.value, self._get_pattern_value(_parent_image))
        self.assertEqual(parent_pid.type, 'text')
        self.assertEqual(parent_pid.object_relation, 'parent-pid')
        self.assertEqual(parent_pid.value, self._get_pattern_value(_parent_pid))
        self.assertEqual(parent_name.type, 'text')
        self.assertEqual(parent_name.object_relation, 'parent-process-name')
        self.assertEqual(parent_name.value, self._get_pattern_value(_parent_name))
        self.assertEqual(child_pid.type, 'text')
        self.assertEqual(child_pid.object_relation, 'child-pid')
        self.assertEqual(child_pid.value, self._get_pattern_value(_child_pid))
        self.assertEqual(hidden.type, 'boolean')
        self.assertEqual(hidden.object_relation, 'hidden')
        self.assertEqual(hidden.value, self._get_pattern_value(is_hidden))
        self.assertEqual(port.type, 'port')
        self.assertEqual(port.object_relation, 'port')
        self.assertEqual(port.value, self._get_pattern_value(_port))

    def _check_process_observable_object(self, attributes, observables, pattern):
        self.assertEqual(len(attributes), 10)
        self._check_attributes_ids_flag('process', pattern, *attributes)
        (hidden, name, pid, port, image, child_pid, parent_command_line,
         parent_process_name, parent_pid, parent_image) = attributes
        process, parent_process, parent_image_object, child_process, image_object = observables.values()
        self.assertEqual(hidden.type, 'boolean')
        self.assertEqual(hidden.object_relation, 'hidden')
        self.assertEqual(hidden.value, process.is_hidden)
        self.assertEqual(pid.type, 'text')
        self.assertEqual(pid.object_relation, 'pid')
        self.assertEqual(pid.value, process.pid)
        self.assertEqual(port.type, 'port')
        self.assertEqual(port.object_relation, 'port')
        self.assertEqual(port.value, self._custom_value(process, 'x_misp_port'))
        self.assertEqual(image.type, 'filename')
        self.assertEqual(image.object_relation, 'image')
        self.assertEqual(image.value, image_object.name)
        self.assertEqual(child_pid.type, 'text')
        self.assertEqual(child_pid.object_relation, 'child-pid')
        self.assertEqual(child_pid.value, child_process.pid)
        self.assertEqual(parent_command_line.type, 'text')
        self.assertEqual(parent_command_line.object_relation, 'parent-command-line')
        self.assertEqual(parent_command_line.value, parent_process.command_line)
        self.assertEqual(parent_pid.type, 'text')
        self.assertEqual(parent_pid.object_relation, 'parent-pid')
        self.assertEqual(parent_pid.value, parent_process.pid)
        self.assertEqual(parent_image.type, 'filename')
        self.assertEqual(parent_image.object_relation, 'parent-image')
        self.assertEqual(parent_image.value, parent_image_object.name)
        return name, parent_process_name

    def _check_reddit_account_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 4)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        user_id, account_login, description, avatar_data, avatar_value = pattern[1:-1].split(' AND ')[1:]
        account_id, account_name, description_attribute, account_avatar = attributes
        self.assertEqual(account_id.type, 'text')
        self.assertEqual(account_id.object_relation, 'account-id')
        self.assertEqual(account_id.value, self._get_pattern_value(user_id))
        self.assertEqual(account_name.type, 'text')
        self.assertEqual(account_name.object_relation, 'account-name')
        self.assertEqual(account_name.value, self._get_pattern_value(account_login))
        self.assertEqual(description_attribute.type, 'text')
        self.assertEqual(description_attribute.object_relation, 'description')
        self.assertEqual(description_attribute.value, self._get_pattern_value(description))
        self.assertEqual(account_avatar.type, 'attachment')
        self.assertEqual(account_avatar.object_relation, 'account-avatar')
        self.assertEqual(account_avatar.value, self._get_pattern_value(avatar_value))
        self.assertEqual(
            self._get_data_value(account_avatar.data),
            self._get_pattern_value(avatar_data)
        )

    def _check_reddit_account_observable_object(self, attributes, observable, pattern):
        self.assertEqual(len(attributes), 4)
        self._check_attributes_ids_flag('user-account', pattern, *attributes)
        account_id, account_name, account_avatar, description_attribute = attributes
        self.assertEqual(account_id.type, 'text')
        self.assertEqual(account_id.object_relation, 'account-id')
        self.assertEqual(account_id.value, observable.user_id)
        self.assertEqual(account_name.type, 'text')
        self.assertEqual(account_name.object_relation, 'account-name')
        self.assertEqual(account_name.value, observable.account_login)
        self.assertEqual(account_avatar.type, 'attachment')
        self.assertEqual(account_avatar.object_relation, 'account-avatar')
        self.assertEqual(
            account_avatar.value, self._custom_value(observable, 'x_misp_account_avatar')['value']
        )
        self.assertEqual(
            self._get_data_value(account_avatar.data),
            self._custom_value(observable, 'x_misp_account_avatar')['data']
        )
        self.assertEqual(description_attribute.type, 'text')
        self.assertEqual(description_attribute.object_relation, 'description')
        self.assertEqual(
            description_attribute.value, self._custom_value(observable, 'x_misp_description')
        )

    def _check_registry_key_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 6)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        key, data, data_type, name, hive, last_modified = attributes
        _key, _data, _data_type, _name, _hive, modified_time = pattern
        # The pattern's escapes taken off, the `%` ones included
        self.assertEqual(key.type, 'regkey')
        self.assertEqual(key.object_relation, 'key')
        self.assertEqual(key.value, 'hkey_local_machine\\system\\bar\\foo')
        self.assertEqual(data.type, 'text')
        self.assertEqual(data.object_relation, 'data')
        self.assertEqual(data.value, '%DATA%\\qwertyuiop')
        self.assertEqual(data_type.type, 'text')
        self.assertEqual(data_type.object_relation, 'data-type')
        self.assertEqual(data_type.value, self._get_pattern_value(_data_type))
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, self._get_pattern_value(_name))
        self.assertEqual(hive.type, 'text')
        self.assertEqual(hive.object_relation, 'hive')
        self.assertEqual(hive.value, self._get_pattern_value(_hive))
        self.assertEqual(last_modified.type, 'datetime')
        self.assertEqual(last_modified.object_relation, 'last-modified')
        self.assertEqual(
            last_modified.value,
            self._datetime_from_str(self._get_pattern_value(modified_time))
        )

    def _check_registry_key_observable_object(self, attributes, observable, pattern):
        self.assertEqual(len(attributes), 6)
        self._check_attributes_ids_flag('windows-registry-key', pattern, *attributes)
        key, modified_time, hive, data, data_type, name = attributes
        values = observable['values'][0]
        self.assertEqual(key.type, 'regkey')
        self.assertEqual(key.object_relation, 'key')
        self.assertEqual(key.value, observable.key)
        self.assertEqual(hive.type, 'text')
        self.assertEqual(hive.object_relation, 'hive')
        self.assertEqual(hive.value, self._custom_value(observable, 'x_misp_hive'))
        self.assertEqual(data.type, 'text')
        self.assertEqual(data.object_relation, 'data')
        self.assertEqual(data.value, values.data)
        self.assertEqual(data_type.type, 'text')
        self.assertEqual(data_type.object_relation, 'data-type')
        self.assertEqual(data_type.value, values.data_type)
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, values.name)
        return modified_time

    def _check_script_object(self, misp_object, stix_object):
        self.assertEqual(misp_object.uuid, stix_object.id.split('--')[1])
        self.assertEqual(misp_object.name, 'script')
        self._assert_multiple_equal(
            misp_object.timestamp, stix_object.created, stix_object.modified
        )
        self._check_object_labels(misp_object, stix_object.labels)
        filename, comment, language, script, state, attachment = misp_object.attributes
        self.assertEqual(filename.value, stix_object.name)
        self.assertEqual(comment.value, stix_object.description)
        self.assertEqual(
            script.value,
            self._custom_value(stix_object, 'x_misp_script')
        )
        attachment_value = self._custom_value(
            stix_object, 'x_misp_script_as_attachment'
        )
        self.assertEqual(attachment.value, attachment_value['value'])
        self.assertEqual(
            self._get_data_value(attachment.data), attachment_value['data']
        )
        self._check_object_attribute_uuid(attachment, stix_object.id)
        return language, state

    def _check_single_file_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 6)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        md5, sha1, sha256, filename, size_in_bytes, entropy = attributes
        MD5, SHA1, SHA256, name, size, x_misp_entropy = pattern
        self.assertEqual(md5.type, 'md5')
        self.assertEqual(md5.object_relation, 'md5')
        self.assertEqual(md5.value, self._get_pattern_value(MD5))
        self.assertEqual(sha1.type, 'sha1')
        self.assertEqual(sha1.object_relation, 'sha1')
        self.assertEqual(sha1.value, self._get_pattern_value(SHA1))
        self.assertEqual(sha256.type, 'sha256')
        self.assertEqual(sha256.object_relation, 'sha256')
        self.assertEqual(sha256.value, self._get_pattern_value(SHA256))
        self.assertEqual(filename.type, 'filename')
        self.assertEqual(filename.object_relation, 'filename')
        self.assertEqual(filename.value, self._get_pattern_value(name))
        self.assertEqual(size_in_bytes.type, 'size-in-bytes')
        self.assertEqual(size_in_bytes.object_relation, 'size-in-bytes')
        self.assertEqual(size_in_bytes.value, self._get_pattern_value(size))
        self.assertEqual(entropy.type, 'float')
        self.assertEqual(entropy.object_relation, 'entropy')
        self.assertEqual(entropy.value, self._get_pattern_value(x_misp_entropy))

    def _check_telegram_account_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 4)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        user_id, account_login, *phone_patterns = pattern[1:-1].split(' AND ')[1:]
        id_attribute, username, *phone_attributes = attributes
        self.assertEqual(id_attribute.type, 'text')
        self.assertEqual(id_attribute.object_relation, 'id')
        self.assertEqual(id_attribute.value, self._get_pattern_value(user_id))
        self.assertEqual(username.type, 'text')
        self.assertEqual(username.object_relation, 'username')
        self.assertEqual(username.value, self._get_pattern_value(account_login))
        for attribute, phone_pattern in zip(phone_attributes, phone_patterns):
            self.assertEqual(attribute.type, 'text')
            self.assertEqual(attribute.object_relation, 'phone')
            self.assertEqual(attribute.value, self._get_pattern_value(phone_pattern))

    def _check_telegram_account_observable_object(self, attributes, observable, pattern):
        self.assertEqual(len(attributes), 4)
        self._check_attributes_ids_flag('user-account', pattern, *attributes)
        user_id, username, *phone_attributes = attributes
        self.assertEqual(user_id.type, 'text')
        self.assertEqual(user_id.object_relation, 'id')
        self.assertEqual(user_id.value, observable.user_id)
        self.assertEqual(username.type, 'text')
        self.assertEqual(username.object_relation, 'username')
        self.assertEqual(username.value, observable.account_login)
        phones = self._custom_value(observable, 'x_misp_phone')
        for attribute, phone_value in zip(phone_attributes, phones):
            self.assertEqual(attribute.type, 'text')
            self.assertEqual(attribute.object_relation, 'phone')
            self.assertEqual(attribute.value, phone_value)

    def _check_twitter_account_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 5)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        display_name, user_id, account_login, followers, *image_pattern = pattern[1:-1].split(' AND ')[1:]
        displayed_name, id_attribute, name, followers_attribute, profile_image = attributes
        self.assertEqual(displayed_name.type, 'text')
        self.assertEqual(displayed_name.object_relation, 'displayed-name')
        self.assertEqual(displayed_name.value, self._get_pattern_value(display_name))
        self.assertEqual(id_attribute.type, 'text')
        self.assertEqual(id_attribute.object_relation, 'id')
        self.assertEqual(id_attribute.value, self._get_pattern_value(user_id))
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, self._get_pattern_value(account_login))
        self.assertEqual(followers_attribute.type, 'text')
        self.assertEqual(followers_attribute.object_relation, 'followers')
        self.assertEqual(followers_attribute.value, self._get_pattern_value(followers))
        self.assertEqual(profile_image.type, 'attachment')
        self.assertEqual(profile_image.object_relation, 'profile-image')
        image_data, image_value = image_pattern
        self.assertEqual(profile_image.value, self._get_pattern_value(image_value))
        self.assertEqual(
            self._get_data_value(profile_image.data),
            self._get_pattern_value(image_data)
        )

    def _check_twitter_account_observable_object(self, attributes, observable, pattern):
        self.assertEqual(len(attributes), 5)
        self._check_attributes_ids_flag('user-account', pattern, *attributes)
        id_attribute, name, displayed_name, followers_attribute, profile_image = attributes
        self.assertEqual(id_attribute.type, 'text')
        self.assertEqual(id_attribute.object_relation, 'id')
        self.assertEqual(id_attribute.value, observable.user_id)
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, observable.account_login)
        self.assertEqual(displayed_name.type, 'text')
        self.assertEqual(displayed_name.object_relation, 'displayed-name')
        self.assertEqual(displayed_name.value, observable.display_name)
        self.assertEqual(followers_attribute.type, 'text')
        self.assertEqual(followers_attribute.object_relation, 'followers')
        self.assertEqual(
            followers_attribute.value, self._custom_value(observable, 'x_misp_followers')
        )
        self.assertEqual(profile_image.type, 'attachment')
        self.assertEqual(profile_image.object_relation, 'profile-image')
        self.assertEqual(
            profile_image.value, self._custom_value(observable, 'x_misp_profile_image')['value']
        )
        self.assertEqual(
            self._get_data_value(profile_image.data),
            self._custom_value(observable, 'x_misp_profile_image')['data']
        )

    def _check_url_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 5)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        url, domain, host, ip, port = attributes
        url_pattern, x_misp_domain, x_misp_host, x_misp_ip, x_misp_port = pattern[1:-1].split(' AND ')
        self.assertEqual(url.type, 'url')
        self.assertEqual(url.object_relation, 'url')
        self.assertEqual(url.value, self._get_pattern_value(url_pattern))
        self.assertEqual(domain.type, 'domain')
        self.assertEqual(domain.object_relation, 'domain')
        self.assertEqual(domain.value, self._get_pattern_value(x_misp_domain))
        self.assertEqual(host.type, 'hostname')
        self.assertEqual(host.object_relation, 'host')
        self.assertEqual(host.value, self._get_pattern_value(x_misp_host))
        self.assertEqual(ip.type, 'ip-dst')
        self.assertEqual(ip.object_relation, 'ip')
        self.assertEqual(ip.value, self._get_pattern_value(x_misp_ip))
        self.assertEqual(port.type, 'port')
        self.assertEqual(port.object_relation, 'port')
        self.assertEqual(port.value, self._get_pattern_value(x_misp_port))

    def _check_url_observable_object(self, attributes, URL, pattern):
        self.assertEqual(len(attributes), 5)
        self._check_attributes_ids_flag('url', pattern, *attributes)
        url, domain, host, ip, port = attributes
        self.assertEqual(url.type, 'url')
        self.assertEqual(url.object_relation, 'url')
        self.assertEqual(url.value, URL.value)
        self.assertEqual(domain.type, 'domain')
        self.assertEqual(domain.object_relation, 'domain')
        self.assertEqual(
            domain.value, self._custom_value(URL, 'x_misp_domain')
        )
        self.assertEqual(host.type, 'hostname')
        self.assertEqual(host.object_relation, 'host')
        self.assertEqual(
            host.value, self._custom_value(URL, 'x_misp_host')
        )
        self.assertEqual(ip.type, 'ip-dst')
        self.assertEqual(ip.object_relation, 'ip')
        self.assertEqual(
            ip.value, self._custom_value(URL, 'x_misp_ip')
        )
        self.assertEqual(port.type, 'port')
        self.assertEqual(port.object_relation, 'port')
        self.assertEqual(
            port.value, self._custom_value(URL, 'x_misp_port')
        )

    def _check_user_account_indicator_object(self, attributes, pattern_list):
        self.assertEqual(len(attributes), 11)
        self.assertTrue(all(attribute.to_ids for attribute in attributes))
        (account_p, display_p, credential, user_id_p, account_login, last_changed_p,
         groups1, groups2, gid, home_dir_p, user_avatar_data, user_avatar_value) = pattern_list
        (account_a, display_a, password, user_id_a, username, last_changed_a,
         group1, group2, group_id, home_dir_a, user_avatar) = attributes
        self.assertEqual(account_a.type, 'text'),
        self.assertEqual(account_a.object_relation, 'account-type')
        self.assertEqual(account_a.value, self._get_pattern_value(account_p))
        self.assertEqual(display_a.type, 'text'),
        self.assertEqual(display_a.object_relation, 'display-name')
        self.assertEqual(display_a.value, self._get_pattern_value(display_p))
        self.assertEqual(password.type, 'text'),
        self.assertEqual(password.object_relation, 'password')
        self.assertEqual(password.value, self._get_pattern_value(credential))
        self.assertEqual(user_id_a.type, 'text'),
        self.assertEqual(user_id_a.object_relation, 'user-id')
        self.assertEqual(user_id_a.value, self._get_pattern_value(user_id_p))
        self.assertEqual(username.type, 'text'),
        self.assertEqual(username.object_relation, 'username')
        self.assertEqual(username.value, self._get_pattern_value(account_login))
        self.assertEqual(last_changed_a.type, 'datetime'),
        self.assertEqual(last_changed_a.object_relation, 'password_last_changed')
        self.assertEqual(
            last_changed_a.value,
            self._datetime_from_str(self._get_pattern_value(last_changed_p))
        )
        self.assertEqual(group1.type, 'text'),
        self.assertEqual(group1.object_relation, 'group')
        self.assertEqual(group1.value, self._get_pattern_value(groups1))
        self.assertEqual(group2.type, 'text'),
        self.assertEqual(group2.object_relation, 'group')
        self.assertEqual(group2.value, self._get_pattern_value(groups2))
        self.assertEqual(group_id.type, 'text'),
        self.assertEqual(group_id.object_relation, 'group-id')
        self.assertEqual(group_id.value, self._get_pattern_value(gid))
        self.assertEqual(home_dir_a.type, 'text'),
        self.assertEqual(home_dir_a.object_relation, 'home_dir')
        self.assertEqual(home_dir_a.value, self._get_pattern_value(home_dir_p))
        self.assertEqual(user_avatar.type, 'attachment'),
        self.assertEqual(user_avatar.object_relation, 'user-avatar')
        self.assertEqual(user_avatar.value, self._get_pattern_value(user_avatar_value))
        self.assertEqual(
            self._get_data_value(user_avatar.data),
            self._get_pattern_value(user_avatar_data)
        )

    def _check_user_account_observable_object(self, observable, pattern, *attributes):
        self.assertEqual(len(attributes), 9)
        self._check_attributes_ids_flag('user-account', pattern, *attributes)
        username, account_type, display_name, user_id, user_avatar, group_id, group1, group2, home_dir = attributes
        self.assertEqual(username.type, 'text'),
        self.assertEqual(username.object_relation, 'username')
        self.assertEqual(username.value, observable.account_login)
        self.assertEqual(account_type.type, 'text'),
        self.assertEqual(account_type.object_relation, 'account-type')
        self.assertEqual(account_type.value, observable.account_type)
        self.assertEqual(display_name.type, 'text'),
        self.assertEqual(display_name.object_relation, 'display-name')
        self.assertEqual(display_name.value, observable.display_name)
        self.assertEqual(user_id.type, 'text'),
        self.assertEqual(user_id.object_relation, 'user-id')
        self.assertEqual(user_id.value, observable.user_id)
        self.assertEqual(user_avatar.type, 'attachment'),
        self.assertEqual(user_avatar.object_relation, 'user-avatar')
        self.assertEqual(
            user_avatar.value, self._custom_value(observable, 'x_misp_user_avatar')['value']
        )
        self.assertEqual(
            self._get_data_value(user_avatar.data),
            self._custom_value(observable, 'x_misp_user_avatar')['data']
        )
        extension = observable.extensions['unix-account-ext']
        self.assertEqual(group_id.type, 'text'),
        self.assertEqual(group_id.object_relation, 'group-id')
        self.assertEqual(group_id.value, extension.gid)
        for attribute, value in zip((group1, group2), extension.groups):
            self.assertEqual(attribute.type, 'text')
            self.assertEqual(attribute.object_relation, 'group')
            self.assertEqual(attribute.value, value)
        self.assertEqual(home_dir.type, 'text')
        self.assertEqual(home_dir.object_relation, 'home_dir')
        self.assertEqual(home_dir.value, extension.home_dir)

    def _check_vulnerability_object(self, misp_object, vulnerability):
        self.assertEqual(misp_object.uuid, vulnerability.id.split('--')[1])
        self.assertEqual(misp_object.name, vulnerability.type)
        self._assert_multiple_equal(
            misp_object.timestamp, vulnerability.created, vulnerability.modified
        )
        self._check_object_labels(misp_object, vulnerability.labels)
        external_id, external_ref1, external_ref2 = vulnerability.external_references
        cve_id, reference1, reference2, description, created, cvss_score, published = misp_object.attributes
        self._assert_multiple_equal(
            cve_id.value,
            vulnerability.name,
            external_id.external_id
        )
        self.assertEqual(reference1.value, external_ref1.url)
        self.assertEqual(reference2.value, external_ref2.url)
        for attribute in (cve_id, reference1, reference2):
            self._check_object_attribute_uuid(attribute, vulnerability.id)
        self.assertEqual(description.value, vulnerability.description)
        self.assertEqual(
            created.value,
            self._datetime_from_str(
                self._custom_value(vulnerability, 'x_misp_created')
            )
        )
        self.assertEqual(
            cvss_score.value,
            self._custom_value(vulnerability, 'x_misp_cvss_score')
        )
        self.assertEqual(
            published.value,
            self._datetime_from_str(
                self._custom_value(vulnerability, 'x_misp_published')
            )
        )

    def _check_vulnerability_object_without_external_references(
            self, misp_object, vulnerability):
        self.assertEqual(misp_object.uuid, vulnerability.id.split('--')[1])
        self.assertEqual(misp_object.name, vulnerability.type)
        object_relations = {
            attribute.object_relation for attribute in misp_object.attributes
        }
        self.assertNotIn('id', object_relations)
        self.assertNotIn('references', object_relations)
        summary = [
            attribute for attribute in misp_object.attributes
            if attribute.object_relation == 'summary'
        ]
        self.assertEqual(
            [(attribute.type, attribute.value) for attribute in summary],
            [('text', 'CVE-2017-11774')]
        )
        self._check_object_attribute_uuid(summary[0], vulnerability.id)

    def _check_x509_indicator_object(self, attributes, pattern):
        self.assertEqual(len(attributes), 13)
        MD5, SHA1, _issuer, spka, spke, spkm, _serial_number, _signature_algorithm, _subject, _version, _not_after, _not_before, x_misp_pem = pattern[1:-1].split(' AND ')
        md5, sha1, issuer, pia, pie, pim, serial_number, signature_algorithm, subject, version, not_after, not_before, pem = attributes
        self.assertEqual(md5.type, 'x509-fingerprint-md5')
        self.assertEqual(md5.object_relation, 'x509-fingerprint-md5')
        self.assertEqual(md5.value, self._get_pattern_value(MD5))
        self.assertEqual(sha1.type, 'x509-fingerprint-sha1')
        self.assertEqual(sha1.object_relation, 'x509-fingerprint-sha1')
        self.assertEqual(sha1.value, self._get_pattern_value(SHA1))
        self.assertEqual(issuer.type, 'text')
        self.assertEqual(issuer.object_relation, 'issuer')
        self.assertEqual(issuer.value, self._get_pattern_value(_issuer))
        self.assertEqual(pia.type, 'text')
        self.assertEqual(pia.object_relation, 'pubkey-info-algorithm')
        self.assertEqual(pia.value, self._get_pattern_value(spka))
        self.assertEqual(pie.type, 'text')
        self.assertEqual(pie.object_relation, 'pubkey-info-exponent')
        self.assertEqual(pie.value, self._get_pattern_value(spke))
        self.assertEqual(pim.type, 'text')
        self.assertEqual(pim.object_relation, 'pubkey-info-modulus')
        self.assertEqual(pim.value, self._get_pattern_value(spkm))
        self.assertEqual(serial_number.type, 'text')
        self.assertEqual(serial_number.object_relation, 'serial-number')
        self.assertEqual(serial_number.value, self._get_pattern_value(_serial_number))
        self.assertEqual(signature_algorithm.type, 'text')
        self.assertEqual(signature_algorithm.object_relation, 'signature_algorithm')
        self.assertEqual(signature_algorithm.value, self._get_pattern_value(_signature_algorithm))
        self.assertEqual(subject.type, 'text')
        self.assertEqual(subject.object_relation, 'subject')
        self.assertEqual(subject.value, self._get_pattern_value(_subject))
        self.assertEqual(version.type, 'text')
        self.assertEqual(version.object_relation, 'version')
        self.assertEqual(version.value, self._get_pattern_value(_version))
        self.assertEqual(not_after.type, 'datetime')
        self.assertEqual(not_after.object_relation, 'validity-not-after')
        self.assertEqual(
            not_after.value,
            self._datetime_from_str(
                self._get_pattern_value(_not_after)
            )
        )
        self.assertEqual(not_before.type, 'datetime')
        self.assertEqual(not_before.object_relation, 'validity-not-before')
        self.assertEqual(
            not_before.value,
            self._datetime_from_str(
                self._get_pattern_value(_not_before)
            )
        )
        self.assertEqual(pem.type, 'text')
        self.assertEqual(pem.object_relation, 'pem')
        self.assertEqual(pem.value, self._get_pattern_value(x_misp_pem))

    def _check_x509_observable_object(self, attributes, observable, pattern):
        self.assertEqual(len(attributes), 13)
        self._check_attributes_ids_flag('x509-certificate', pattern, *attributes)
        (md5, sha1, issuer, serial_number, signature_algorithm, subject, pia,
         pie, pim, not_after, not_before, version, pem) = attributes
        self.assertEqual(md5.type, 'x509-fingerprint-md5')
        self.assertEqual(md5.object_relation, 'x509-fingerprint-md5')
        self.assertEqual(md5.value, observable.hashes['MD5'])
        self.assertEqual(sha1.type, 'x509-fingerprint-sha1')
        self.assertEqual(sha1.object_relation, 'x509-fingerprint-sha1')
        self.assertEqual(sha1.value, observable.hashes['SHA-1'])
        self.assertEqual(issuer.type, 'text')
        self.assertEqual(issuer.object_relation, 'issuer')
        self.assertEqual(issuer.value, observable.issuer)
        self.assertEqual(serial_number.type, 'text')
        self.assertEqual(serial_number.object_relation, 'serial-number')
        self.assertEqual(serial_number.value, observable.serial_number)
        self.assertEqual(signature_algorithm.type, 'text')
        self.assertEqual(signature_algorithm.object_relation, 'signature_algorithm')
        self.assertEqual(signature_algorithm.value, observable.signature_algorithm)
        self.assertEqual(subject.type, 'text')
        self.assertEqual(subject.object_relation, 'subject')
        self.assertEqual(subject.value, observable.subject)
        self.assertEqual(pia.type, 'text')
        self.assertEqual(pia.object_relation, 'pubkey-info-algorithm')
        self.assertEqual(pia.value, observable.subject_public_key_algorithm)
        self.assertEqual(pie.type, 'text')
        self.assertEqual(pie.object_relation, 'pubkey-info-exponent')
        self.assertEqual(pie.value, observable.subject_public_key_exponent)
        self.assertEqual(pim.type, 'text')
        self.assertEqual(pim.object_relation, 'pubkey-info-modulus')
        self.assertEqual(pim.value, observable.subject_public_key_modulus)
        self.assertEqual(not_after.type, 'datetime')
        self.assertEqual(not_after.object_relation, 'validity-not-after')
        self.assertEqual(not_after.value, observable.validity_not_after)
        self.assertEqual(not_before.type, 'datetime')
        self.assertEqual(not_before.object_relation, 'validity-not-before')
        self.assertEqual(not_before.value, observable.validity_not_before)
        self.assertEqual(version.type, 'text')
        self.assertEqual(version.object_relation, 'version')
        self.assertEqual(version.value, observable.version)
        self.assertEqual(pem.type, 'text')
        self.assertEqual(pem.object_relation, 'pem')
        self.assertEqual(pem.value, self._custom_value(observable, 'x_misp_pem'))

    ################################################################################
    #                              UTILITY FUNCTIONS.                              #
    ################################################################################

    @staticmethod
    def _get_parsed_email_pattern(full_pattern):
        email_pattern = defaultdict(list)
        for pattern in full_pattern[1:-1].split(' AND '):
            identifier, value = pattern.split(' = ')
            email_pattern[identifier.split(':')[1]].append(value.strip("'"))
        return {key: value[0] if len(value) == 1 else value for key, value in email_pattern.items()}

    @staticmethod
    def _get_parsed_file_and_pe_pattern(full_pattern):
        file_pattern = []
        pe_pattern = []
        section_pattern = []
        for pattern in full_pattern[1:-1].split(' AND '):
            # The pe values, on the predefined extension or in the room of
            # the MISP property extension standing for it, a section's by its
            # index or its room key
            if (":extensions.'windows-pebinary-ext'." in pattern
                    or '.windows_pebinary_ext.' in pattern):
                if '.sections[' in pattern or ".sections.'" in pattern:
                    section_pattern.append(pattern)
                else:
                    pe_pattern.append(pattern)
            else:
                file_pattern.append(pattern)
        return file_pattern, pe_pattern, section_pattern

    @staticmethod
    def _get_parsed_file_pattern(full_pattern):
        file_pattern = []
        for pattern in full_pattern[1:-1].split(' AND '):
            if 'content_ref' not in pattern:
                file_pattern.append(pattern)
                continue
            if any(feature in pattern for feature in ('payload_bin', 'filename', 'hashes')):
                file_pattern.append(pattern)
        return file_pattern
