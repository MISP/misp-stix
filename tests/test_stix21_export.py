#!/usr/bin/env python
# -*- coding: utf-8 -*-

import inspect
import json
from collections import defaultdict
from datetime import datetime, timezone
from jsonschema import Draft202012Validator
from misp_stix_converter import (
    InternalSTIX2toMISPParser, InvalidMISPInputError, MISPtoSTIX21Mapping,
    MISPtoSTIX21Parser, misp_collection_to_stix2, misp_to_stix2)
from pathlib import Path
from pymisp import MISPAttribute, MISPEvent
from referencing import Registry, Resource
from stix2.parsing import parse as stix2_parse
from stix2.v21.bundle import Bundle
from stix2.v21.sdo import Indicator
from tempfile import TemporaryDirectory
from unittest.mock import patch
from . import test_events
from .test_events import *
from .test_internal_stix21_bundles import TestInternalSTIX21Bundles
from .update_documentation import (
    AttributesDocumentationUpdater, GalaxiesDocumentationUpdater,
    ObjectsDocumentationUpdater)
from ._test_stix import (
    MISP_ATTRIBUTE_EXTENSION_ID, MISP_EXTENSION_OBJECT_IDS,
    MISP_GALAXY_CLUSTER_EXTENSION_ID, MISP_OBJECT_EXTENSION_ID,
    MISP_PROJECT_IDENTITY_ID, MISP_PROPERTY_EXTENSION_ID,
    PACKAGED_MISP_EXTENSIONS, TestSTIX21, spell_non_pattern_value)
from ._test_stix_export import TestCollectionSTIX2Export, TestSTIX2Export, TestSTIX21Export


_TESTS = Path(__file__).resolve().parent
_REPOSITORY = _TESTS.parent
# The suite is named from the property extension's id. It is a copy of the
# suite the OASIS Common Object Repository publishes, synced from it by
# tools/update_misp_extensions.py: the `schema` URL of each definition is the
# suite's directory on the repository's main branch, and the `$id` of each
# schema is where its file sits on that branch
_MISP_EXTENSION_COPY = _REPOSITORY / 'data' / 'misp-extensions'
_MISP_EXTENSION_SUITE = (
    _MISP_EXTENSION_COPY / 'extension-definition-specifications' /
    f"misp-{MISP_PROPERTY_EXTENSION_ID.split('--')[1][:3]}"
)
_MISP_EXTENSION_SUITE_URL = (
    'https://github.com/oasis-open/cti-stix-common-objects/tree/main/'
    'extension-definition-specifications/misp-5ec'
)
_MAIN_BRANCH_URL = (
    'https://raw.githubusercontent.com/oasis-open/cti-stix-common-objects/main'
)
# The STIX 2.1 base schemas, from the cti-stix2-json-schemas submodule
_STIX2_BASE_SCHEMAS_SUBMODULE = _REPOSITORY / 'data' / 'cti-stix2-json-schemas'
_STIX2_BASE_SCHEMAS = _STIX2_BASE_SCHEMAS_SUBMODULE / 'schemas' / 'common'
_ACS_EXTENSION_ID = 'extension-definition--3a65884d-005a-4290-8335-cb2d778a83ce'

_COUNTRY_META_PROPERTY_NAMES = {
    'Capital': 'capital',
    'Continent': 'continent',
    'CurrencyCode': 'currencycode',
    'CurrencyName': 'currencyname',
    'ISO': 'iso',
    'ISO3': 'iso3',
    'Languages': 'languages',
    'Population': 'population'
}


class TestSTIX21GenericExport(TestSTIX21Export, TestSTIX21):
    def setUp(self):
        self.parser = MISPtoSTIX21Parser()

    def _check_bundle_features(self, length):
        self._strip_misp_extensions()
        bundle = self.parser.bundle
        self.assertEqual(bundle.type, 'bundle')
        self.assertEqual(len(bundle.objects), length)
        return bundle.objects

    def _check_pattern_features(self, indicator):
        self.assertEqual(indicator.pattern_type, 'stix')
        self.assertEqual(indicator.pattern_version, '2.1')

    def _check_spec_versions(self, stix_objects):
        for stix_object in stix_objects:
            self.assertEqual(stix_object.spec_version, '2.1')


class TestSTIX21InputContract(TestSTIX21GenericExport):
    def test_garbage_input_raises_invalid_misp_input(self):
        with self.assertRaises(InvalidMISPInputError):
            self.parser.parse_json_content({'foo': 'bar'})

    def test_event_timestamp_fallback_is_timezone_aware(self):
        # No event timestamp is available, so `event_timestamp` falls back
        # to the current time, which must be timezone-aware like every
        # other timestamp produced by the parser.
        self.assertIsNotNone(self.parser.event_timestamp.tzinfo)

    def test_single_bare_attribute_converts(self):
        self.parser.parse_json_content(get_indicator_attribute())
        self.assertIsNotNone(self.parser.bundle)
        self.assertTrue(
            any(o.type == 'indicator' for o in self.parser.stix_objects)
        )

    def test_bare_attribute_collection_converts(self):
        self.parser.parse_json_content(
            {'Attribute': [get_indicator_attribute()]}
        )
        self.assertIsNotNone(self.parser.bundle)
        self.assertTrue(
            any(o.type == 'indicator' for o in self.parser.stix_objects)
        )

    def test_top_level_event_list_converts(self):
        self.parser.parse_json_content([get_base_event()])
        self.assertIsNotNone(self.parser.bundle)
        self.assertTrue(
            any(o.type in ('grouping', 'report')
                for o in self.parser.stix_objects)
        )

    def test_bare_attribute_list_converts(self):
        self.parser.parse_json_content([get_indicator_attribute()])
        self.assertIsNotNone(self.parser.bundle)
        self.assertTrue(
            any(o.type == 'indicator' for o in self.parser.stix_objects)
        )

    def test_bare_object_list_converts(self):
        self.parser.parse_json_content(
            [{'Object': get_domain_ip_object()}]
        )
        self.assertIsNotNone(self.parser.bundle)
        self.assertTrue(
            any(o.type == 'observed-data' for o in self.parser.stix_objects)
        )

    def test_bare_event_converts(self):
        # The original trigger: a bare event (no `Event` wrapper).
        self.parser.parse_json_content(get_base_event()['Event'])
        self.assertIsNotNone(self.parser.bundle)
        self.assertTrue(
            any(o.type in ('grouping', 'report')
                for o in self.parser.stix_objects)
        )

    def test_wrapped_event_converts(self):
        self.parser.parse_json_content(get_base_event())
        self.assertIsNotNone(self.parser.bundle)
        self.assertTrue(
            any(o.type in ('grouping', 'report')
                for o in self.parser.stix_objects)
        )

    def test_empty_dict_raises_invalid_misp_input(self):
        with self.assertRaises(InvalidMISPInputError):
            self.parser.parse_json_content({})

    def test_empty_list_is_valid_but_empty(self):
        # Empty != invalid: an empty collection yields 0 objects, no raise.
        self.parser.parse_json_content([])
        self.assertEqual(len(self.parser.stix_objects), 0)

    def test_junk_list_raises_invalid_misp_input(self):
        with self.assertRaises(InvalidMISPInputError):
            self.parser.parse_json_content([{'foo': 'bar'}])

    def test_non_misp_scalar_raises_invalid_misp_input(self):
        # A JSON scalar is not MISP and must not be substring-routed by a
        # stray 'type'/'response' occurrence.
        with self.assertRaises(InvalidMISPInputError):
            self.parser.parse_json_content('"a string mentioning type"')

    def test_misp_shaped_invalid_content_is_not_invalid_input(self):
        # Has `type` → looks like MISP format → a Validation Error (recorded),
        # never an Invalid Input (raised).
        try:
            self.parser.parse_json_content({'type': 'domain'})
        except InvalidMISPInputError:
            self.fail('MISP-shaped content must not raise InvalidMISPInputError')
        self.assertTrue(self.parser.errors)

    def test_invalid_attribute_in_collection_is_non_breaking(self):
        self.parser.parse_json_content(
            {'Attribute': [get_invalid_attribute(), get_indicator_attribute()]}
        )
        # One bad attribute must not block the rest of the batch.
        self.assertTrue(
            any(o.type == 'indicator' for o in self.parser.stix_objects)
        )
        # The Validation Error is attributed to its context, not 'misp event'.
        self.assertIn('attributes collection', self.parser.errors)
        self.assertNotIn('misp event', self.parser.errors)

    def test_partial_orgc_reports_missing_uuid_without_crashing(self):
        event = get_base_event()
        del event['Event']['Orgc']['uuid']
        # Must not raise (previously a generator was joined then len()'d).
        self.parser.parse_json_content(event)
        errors = ' '.join(
            message for messages in self.parser.errors.values()
            for message in messages
        )
        self.assertIn(
            'Error with the Orgc field missing its uuid value.', errors
        )

    @staticmethod
    def _unloadable(record: dict) -> dict:
        # pymisp reads every timestamp as an int: this one cannot be loaded.
        return {**record, 'timestamp': 'not a timestamp'}

    def _object_ids(self, uuid: str) -> list:
        return [
            stix_object.id for stix_object in self.parser.stix_objects
            if stix_object.id.endswith(uuid)
        ]

    def test_unloadable_attribute_costs_only_that_attribute(self):
        event = get_base_event()
        event['Event']['Attribute'] = [
            self._unloadable(get_indicator_attribute() | {
                'uuid': '11111111-1111-4111-8111-111111111111',
                'type': 'ip-src', 'value': '1.2.3.4'
            }),
            get_indicator_attribute()
        ]
        self.parser.parse_json_content(event)
        event_uuid = event['Event']['uuid']
        attribute_uuid = get_indicator_attribute()['uuid']
        self.assertIn(
            f'indicator--{attribute_uuid}', self._object_ids(attribute_uuid)
        )
        self.assertFalse(
            self._object_ids('11111111-1111-4111-8111-111111111111')
        )
        errors = self.parser.errors[event_uuid]
        self.assertTrue(
            any(error.startswith('Error loading Attribute') for error in errors)
        )
        self.assertFalse(
            any(error.startswith('Error loading Event') for error in errors)
        )

    def test_unloadable_object_attribute_costs_only_that_object(self):
        event = get_base_event()
        misp_object = get_domain_ip_object()
        misp_object['Attribute'][0] = self._unloadable(
            misp_object['Attribute'][0]
        )
        event['Event']['Attribute'] = [get_indicator_attribute()]
        event['Event']['Object'] = [misp_object]
        self.parser.parse_json_content(event)
        self.assertTrue(self._object_ids(get_indicator_attribute()['uuid']))
        self.assertFalse(self._object_ids(misp_object['uuid']))
        self.assertTrue(
            any(o.type in ('grouping', 'report')
                for o in self.parser.stix_objects)
        )
        self.assertTrue(
            any(error.startswith('Error loading Object')
                for error in self.parser.errors[event['Event']['uuid']])
        )

    def test_unloadable_event_costs_only_that_event_of_a_collection(self):
        bad = self._unloadable(get_base_event()['Event'])
        bad['uuid'] = '44444444-4444-4444-8444-444444444444'
        good = get_event_with_domain_attribute()
        for label, events in (('first', [{'Event': bad}, good]),
                              ('last', [good, {'Event': bad}])):
            with self.subTest(label):
                self.setUp()
                self.parser.parse_json_content(
                    {'response': deepcopy(events)}
                )
                self.assertTrue(
                    self._object_ids(get_indicator_attribute()['uuid'])
                )
                self.assertTrue(self._object_ids(good['Event']['uuid']))
                self.assertFalse(self._object_ids(bad['uuid']))
                self.assertTrue(
                    any(error.startswith('Error loading Event')
                        for error in self.parser.errors[bad['uuid']])
                )
                self.assertEqual(
                    self.parser.bundle.id, f"bundle--{good['Event']['uuid']}"
                )

    def test_unloadable_lone_event_is_recorded_not_raised(self):
        event = get_event_with_domain_attribute()
        event['Event'] = self._unloadable(event['Event'])
        self.parser.parse_json_content(event)
        self.assertFalse(self.parser.stix_objects)
        self.assertEqual(self.parser.bundle.type, 'bundle')
        self.assertTrue(
            any(error.startswith('Error loading Event')
                for error in self.parser.errors[event['Event']['uuid']])
        )

    def test_event_conversion_leaves_the_input_untouched(self):
        event = get_event_with_domain_attribute()
        event['Event']['Object'] = [get_domain_ip_object()]
        original = deepcopy(event)
        self.parser.parse_json_content(event)
        self.assertTrue(self._object_ids(event['Event']['Object'][0]['uuid']))
        self.assertEqual(event, original)

    def test_event_validation_warnings_filed_under_their_event(self):
        first = get_event_with_domain_attribute()
        second = get_base_event()
        second['Event']['uuid'] = '55555555-5555-4555-8555-555555555555'
        second['Event']['Attribute'] = [
            get_indicator_attribute() | {
                'uuid': '66666666-6666-4666-8666-666666666666',
                'type': 'ip-src', 'value': 'not an ip address'
            }
        ]
        self.parser.parse_json_content([first, second])
        warnings = self.parser.warnings
        self.assertIn(second['Event']['uuid'], warnings)
        self.assertNotIn(first['Event']['uuid'], warnings)

    def test_unloadable_records_named_by_their_uuid(self):
        # pymisp says what fails to load, not which record: the Error filed
        # under the event or the collection names the uuid of the record lost
        attribute = self._unloadable(get_indicator_attribute() | {
            'uuid': '11111111-1111-4111-8111-111111111111',
            'type': 'ip-src', 'value': '1.2.3.4'
        })
        misp_object = self._unloadable(get_domain_ip_object())
        event = get_base_event()
        event['Event']['Attribute'] = [attribute]
        event['Event']['Object'] = [misp_object]
        lost_attribute = f"Error loading Attribute <{attribute['uuid']}>: "
        lost_object = f"Error loading Object <{misp_object['uuid']}>: "
        for entry_point, content, identifier, prefixes in (
                ('parse_json_content', event, event['Event']['uuid'],
                 [lost_attribute, lost_object]),
                ('parse_misp_attributes', [attribute],
                 'attributes collection', [lost_attribute]),
                ('parse_misp_attribute', attribute, 'attribute feed',
                 [lost_attribute]),
                ('parse_misp_object', misp_object, 'objects collection',
                 [lost_object]),
                ('parse_misp_object', {'Object': [misp_object]},
                 'objects collection', [lost_object]),
                ('parse_misp_objects', [{'Object': misp_object}],
                 'objects collection', [lost_object]),
                ('parse_misp_attributes', [{'uuid': 123, 'type': 'ip-src'}],
                 'attributes collection', ['Error loading Attribute: '])):
            with self.subTest(entry_point=entry_point, identifier=identifier):
                self.setUp()
                getattr(self.parser, entry_point)(deepcopy(content))
                errors = self.parser.errors[identifier]
                self.assertEqual(len(errors), len(prefixes))
                for error, prefix in zip(errors, prefixes):
                    self.assertTrue(error.startswith(prefix), error)

    def test_unloadable_object_in_objects_entry_points(self):
        bad = self._unloadable(get_domain_ip_object())
        good = get_domain_ip_object() | {
            'uuid': '77777777-7777-4777-8777-777777777777'
        }
        for entry_point, content, converted in (
                ('parse_misp_object', bad, ()),
                ('parse_misp_objects', [{'Object': bad}, {'Object': good}],
                 (good['uuid'],))):
            with self.subTest(entry_point):
                self.setUp()
                getattr(self.parser, entry_point)(deepcopy(content))
                self.assertTrue(
                    any(error.startswith('Error loading Object')
                        for error in self.parser.errors['objects collection'])
                )
                self.assertFalse(self._object_ids(bad['uuid']))
                for uuid in converted:
                    self.assertTrue(self._object_ids(uuid))


class TestSTIX21Diagnostics(TestSTIX21GenericExport):
    def test_diagnostics_count_error_occurrences(self):
        self._check_diagnostics_count_error_occurrences()

    def test_diagnostics_keep_warnings_in_recording_order(self):
        self._check_diagnostics_keep_recording_order()

    def test_entry_result_carries_no_counts(self):
        self._check_entry_result_carries_no_counts('2.1')


class TestSTIX21ExtensionPropertyNames(TestSTIX21):
    def test_unusable_extension_property_names_are_escaped(self):
        from misp_stix_converter.tools.misp_object_templates import (
            _extension_property_name)
        for relation, name in (
                # Too short, or not starting with a letter: the prefix
                ('ip', 'misp_ip'), ('id', 'misp_id'),
                ('2fa-device-ip', 'misp_2fa_device_ip'),
                # A name the extension body uses for itself: the prefix
                ('Original Names', 'misp_original_names'),
                ('extension_type', 'misp_extension_type'),
                ('original_names', 'misp_original_names'),
                ('windows_pebinary_ext', 'misp_windows_pebinary_ext'),
                ('sections', 'misp_sections'), ('values', 'misp_values'),
                # A suffix STIX types as hex or base64: a trailing `_`
                ('origin:Temp.Hex', 'origin_temp_hex_'),
                ('payload_bin', 'payload_bin_'),
                # Both: the prefix, then the suffix
                ('-hex', 'misp__hex_')):
            with self.subTest(relation=relation):
                self.assertEqual(_extension_property_name(relation), name)

    def test_usable_extension_property_names_are_the_bare_fold(self):
        from misp_stix_converter.tools.misp_object_templates import (
            _extension_property_name)
        # Over 250 characters is left unenforced, as for custom properties
        long_name = 'a' * 251
        for relation, name in (
                ('KnownMalicious', 'knownmalicious'),
                ('ransomnotes_refs', 'ransomnotes_refs'),
                ('misp-uuid', 'misp_uuid'), (long_name, long_name),
                # The fixed MISP fields satisfy the rule already
                ('filename', 'filename'), ('url', 'url'),
                ('malware_sample', 'malware_sample'),
                ('attachment', 'attachment'), ('opinion', 'opinion'),
                ('author_ref', 'author_ref')):
            with self.subTest(relation=relation):
                self.assertEqual(_extension_property_name(relation), name)

    def test_misp_extension_ids_are_fixed(self):
        from misp_stix_converter.tools import misp_object_templates
        self.assertEqual(
            (
                misp_object_templates._MISP_ATTRIBUTE_EXTENSION_ID,
                misp_object_templates._MISP_OBJECT_EXTENSION_ID,
                misp_object_templates._MISP_GALAXY_CLUSTER_EXTENSION_ID,
                misp_object_templates._MISP_PROPERTY_EXTENSION_ID,
                misp_object_templates._MISP_PROJECT_IDENTITY_ID
            ),
            (
                MISP_ATTRIBUTE_EXTENSION_ID, MISP_OBJECT_EXTENSION_ID,
                MISP_GALAXY_CLUSTER_EXTENSION_ID, MISP_PROPERTY_EXTENSION_ID,
                MISP_PROJECT_IDENTITY_ID
            )
        )


class TestSTIX21MISPExtensions(TestSTIX21):
    _MISP_TYPES = {
        MISP_ATTRIBUTE_EXTENSION_ID: 'misp-attribute',
        MISP_OBJECT_EXTENSION_ID: 'misp-object',
        MISP_GALAXY_CLUSTER_EXTENSION_ID: 'misp-galaxy-cluster'
    }
    _TIMESTAMP = '2020-10-25T16:22:00.000Z'

    @classmethod
    def setUpClass(cls):
        if not (_STIX2_BASE_SCHEMAS / 'core.json').exists():
            submodule = _STIX2_BASE_SCHEMAS_SUBMODULE.relative_to(_REPOSITORY)
            raise FileNotFoundError(
                f'No STIX 2.1 base schemas in {_STIX2_BASE_SCHEMAS}: run '
                f'`git submodule update --init {submodule.as_posix()}`'
            )
        # The `misp-*` schemas reference the STIX base schemas by their
        # published URLs: with the submodule's copies registered under those
        # URLs, nothing is fetched
        schema_files = (
            *_STIX2_BASE_SCHEMAS.glob('*.json'),
            *cls._misp_extension_schema_files()
        )
        cls._registry = Registry().with_resources(
            (schema['$id'], Resource.from_contents(schema))
            for schema in map(cls._load, schema_files)
        )
        cls._type_validators = {
            type_name: cls._validator(cls._schema_file(identifier))
            for identifier, type_name in cls._MISP_TYPES.items()
        }
        cls._property_extension_validator = cls._validator(
            cls._schema_file(MISP_PROPERTY_EXTENSION_ID)
        )

    @staticmethod
    def _load(path: Path) -> dict:
        return json.loads(path.read_text(encoding='utf-8'))

    @classmethod
    def _schema_file(cls, identifier: str) -> Path:
        # The property extension's first schema file sits at the top of the
        # suite, each `misp-*` type's schema in a directory named after it
        if identifier in cls._MISP_TYPES:
            return (
                _MISP_EXTENSION_SUITE / cls._MISP_TYPES[identifier] /
                f'{identifier}.json'
            )
        return _MISP_EXTENSION_SUITE / f'{identifier}.json'

    @staticmethod
    def _misp_extension_schema_files() -> list:
        examples = _MISP_EXTENSION_SUITE / 'examples'
        return [
            path for path in _MISP_EXTENSION_SUITE.rglob('*.json')
            if not path.is_relative_to(examples)
        ]

    @classmethod
    def _validator(cls, path: Path) -> Draft202012Validator:
        return Draft202012Validator(cls._load(path), registry=cls._registry)

    def _misp_extension_errors(self, stix_object: dict) -> list:
        # A `misp-*` object against its type schema, a standard object
        # carrying the property extension against the extension's first
        # schema file, which holds the body schema
        validators = []
        if stix_object['type'] in self._type_validators:
            validators.append(self._type_validators[stix_object['type']])
        if MISP_PROPERTY_EXTENSION_ID in stix_object.get('extensions', {}):
            validators.append(self._property_extension_validator)
        return [
            f'{error.json_path}: {error.message}' for validator in validators
            for error in validator.iter_errors(stix_object)
        ]

    def _assert_accepted(self, stix_object: dict):
        self.assertEqual(self._misp_extension_errors(stix_object), [])

    def _assert_rejected(self, stix_object: dict):
        self.assertNotEqual(self._misp_extension_errors(stix_object), [])

    ############################################################################
    #                   PACKAGED MISP EXTENSION OBJECTS TESTS                  #
    ############################################################################

    def test_packaged_misp_extensions_carry_the_fixed_ids(self):
        identifiers = (
            *self._MISP_TYPES, MISP_PROPERTY_EXTENSION_ID,
            MISP_PROJECT_IDENTITY_ID
        )
        self.assertEqual(
            sorted(path.name for path in PACKAGED_MISP_EXTENSIONS.glob('*')),
            sorted(f'{identifier}.json' for identifier in identifiers)
        )
        for identifier in identifiers:
            with self.subTest(identifier=identifier):
                stix_object = stix2_parse(
                    self._load(PACKAGED_MISP_EXTENSIONS / f'{identifier}.json')
                )
                self.assertEqual(stix_object.id, identifier)

    def test_packaged_misp_extension_definitions(self):
        base_validator = self._validator(
            _STIX2_BASE_SCHEMAS / 'extension-definition.json'
        )
        definitions = (
            (MISP_ATTRIBUTE_EXTENSION_ID, 'MISP Attribute Extension',
             'new-sdo'),
            (MISP_OBJECT_EXTENSION_ID, 'MISP Object Extension', 'new-sdo'),
            (MISP_GALAXY_CLUSTER_EXTENSION_ID, 'MISP Galaxy Cluster Extension',
             'new-sdo'),
            (MISP_PROPERTY_EXTENSION_ID, 'MISP Property Extension',
             'property-extension')
        )
        for identifier, name, extension_type in definitions:
            with self.subTest(name=name):
                definition = self._load(
                    PACKAGED_MISP_EXTENSIONS / f'{identifier}.json'
                )
                self.assertEqual(list(base_validator.iter_errors(definition)), [])
                schema = self._schema_file(identifier)
                path = schema.relative_to(_MISP_EXTENSION_COPY).as_posix()
                self.assertEqual(
                    self._load(schema)['$id'], f'{_MAIN_BRANCH_URL}/{path}'
                )
                # The date of the first release carrying them, at midnight
                created = definition.pop('created')
                self.assertRegex(created, r'^\d{4}-\d{2}-\d{2}T00:00:00\.000Z$')
                description = definition.pop('description')
                self.assertRegex(description, r'^[A-Z][^.]+\.$')
                self.assertEqual(
                    definition,
                    {
                        'type': 'extension-definition', 'spec_version': '2.1',
                        'id': identifier,
                        'created_by_ref': MISP_PROJECT_IDENTITY_ID,
                        'modified': created, 'name': name,
                        'schema': _MISP_EXTENSION_SUITE_URL,
                        'version': '1.0.0', 'extension_types': [extension_type]
                    }
                )

    def test_packaged_misp_project_identity(self):
        # What MISP exports already carry for this id, at the time its uuid
        # encodes
        self.assertEqual(
            self._load(
                PACKAGED_MISP_EXTENSIONS / f'{MISP_PROJECT_IDENTITY_ID}.json'
            ),
            {
                'type': 'identity', 'spec_version': '2.1',
                'id': MISP_PROJECT_IDENTITY_ID,
                'created': '2015-09-14T15:40:21.000Z',
                'modified': '2015-09-14T15:40:21.000Z', 'name': 'MISP',
                'identity_class': 'organization'
            }
        )

    ############################################################################
    #                     MISP EXTENSION SCHEMAS SELF TESTS                    #
    ############################################################################

    def _misp_attribute(self) -> dict:
        return {
            'type': 'misp-attribute', 'spec_version': '2.1',
            'id': 'misp-attribute--91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f',
            'created_by_ref': 'identity--a0c22599-9e58-4da4-96ac-7051603fa951',
            'created': self._TIMESTAMP, 'modified': self._TIMESTAMP,
            'labels': [
                'misp:type="malware-sample"', 'misp:category="Payload delivery"'
            ],
            'extensions': {
                MISP_ATTRIBUTE_EXTENSION_ID: {'extension_type': 'new-sdo'}
            },
            'attribute_type': 'malware-sample', 'value': 'oui|not an md5',
            'category': 'Payload delivery', 'comment': 'Invalid MD5',
            'to_ids': False, 'first_seen': self._TIMESTAMP,
            'last_seen': self._TIMESTAMP, 'data': 'b3Vp'
        }

    def _misp_galaxy_cluster(self) -> dict:
        return {
            'type': 'misp-galaxy-cluster', 'spec_version': '2.1',
            'id': 'misp-galaxy-cluster--24430dc6-9c27-4b3c-a5e7-6dda478fffa0',
            'created': self._TIMESTAMP, 'modified': self._TIMESTAMP,
            'labels': ['misp:galaxy-name="Tea Matrix"'],
            'extensions': {
                MISP_GALAXY_CLUSTER_EXTENSION_ID: {'extension_type': 'new-sdo'}
            },
            'galaxy_name': 'Tea Matrix', 'galaxy_type': 'tea-matrix',
            'galaxy_description': 'Tea Matrix', 'value': 'Milk in tea',
            'description': 'Milk in tea',
            'meta': {
                'supported': 'Yes', 'kill_chain': ['tea:black', 'tea:green'],
                'origin_Temp_Hex': 'Chai'
            },
            'original_names': {'origin_Temp_Hex': 'origin:Temp.Hex'}
        }

    def _misp_object(self) -> dict:
        return {
            'type': 'misp-object', 'spec_version': '2.1',
            'id': 'misp-object--695e7924-2518-4054-9cea-f82853a37410',
            'created_by_ref': 'identity--a0c22599-9e58-4da4-96ac-7051603fa951',
            'created': self._TIMESTAMP, 'modified': self._TIMESTAMP,
            'labels': ['misp:name="bank-account"', 'misp:category="financial"'],
            'extensions': {
                MISP_OBJECT_EXTENSION_ID: {'extension_type': 'new-sdo'}
            },
            'name': 'bank-account', 'meta_category': 'financial',
            'comment': 'Bank account', 'first_seen': self._TIMESTAMP,
            'last_seen': self._TIMESTAMP,
            'attributes': [
                {
                    'type': 'iban', 'object_relation': 'iban',
                    'value': 'LU1234567890ABCDEF1234567890',
                    'category': 'Financial fraud', 'comment': 'IBAN',
                    'to_ids': True,
                    'uuid': 'e7ad2f3a-4fd8-4a4e-8c34-2a6e3f4c1b55',
                    'first_seen': self._TIMESTAMP,
                    'last_seen': self._TIMESTAMP
                },
                {
                    'type': 'attachment', 'object_relation': 'statement',
                    'value': 'statement.pdf', 'to_ids': False, 'data': 'b3Vp'
                }
            ]
        }

    @staticmethod
    def _standard_object(stix_type: str = 'file', **body) -> dict:
        # The first schema file reads nothing but the extension
        return {
            'type': stix_type, 'spec_version': '2.1',
            'id': f'{stix_type}--5e384ae7-672c-4250-9cda-3b4da964451a',
            'extensions': {
                MISP_PROPERTY_EXTENSION_ID: {
                    'extension_type': 'property-extension', **body
                }
            }
        }

    def test_misp_extension_schemas_are_valid_schemas(self):
        for path in self._misp_extension_schema_files():
            with self.subTest(schema=path.name):
                Draft202012Validator.check_schema(self._load(path))

    def test_property_extension_schema_accepts_the_shapes_the_export_writes(self):
        for case, stix_object in (
                ('scalar', self._standard_object(text='oui', is_ca=True)),
                ('list of two', self._standard_object(text=['oui', 'non'])),
                ('value with data',
                 self._standard_object(
                     attachment={'value': 'oui.txt', 'data': 'b3Vp'}
                 )),
                ('list mixing both',
                 self._standard_object(
                     attachment=[
                         'oui.txt', {'value': 'non.txt', 'data': 'bm9u'}
                     ]
                 )),
                ('fixed fields',
                 self._standard_object(
                     'opinion', opinion=50,
                     author_ref='identity--a0c22599-9e58-4da4-96ac-7051603fa951'
                 )),
                ('escaped names and their spellings',
                 self._standard_object(
                     'attack-pattern', misp_ip='1.2.3.4',
                     origin_temp_hex_='Chai',
                     original_names={'origin_temp_hex_': 'origin:Temp.Hex'}
                 )),
                ('sections room',
                 self._standard_object(
                     windows_pebinary_ext={
                         'text': 'PE leftover',
                         'sections': {'0': {'text': 'Section 0 leftover'}}
                     }
                 )),
                ('sparse sections room alone',
                 self._standard_object(
                     windows_pebinary_ext={
                         'sections': {'1': {'text': 'oui'}, '10': {'text': 'non'}}
                     }
                 )),
                ('values room',
                 self._standard_object(
                     'windows-registry-key', text='Key leftover',
                     values={'1': {'text': ['Value 1', 'leftovers']}}
                 ))):
            with self.subTest(case=case):
                self._assert_accepted(stix_object)

    def test_property_extension_schema_rejects_what_the_export_never_writes(self):
        for case, stix_object in (
                ('list of one', self._standard_object(text=['oui'])),
                ('empty list', self._standard_object(text=[])),
                ('value with no data',
                 self._standard_object(attachment={'value': 'oui.txt'})),
                ('empty values room',
                 self._standard_object('windows-registry-key', values={})),
                ('empty sections room',
                 self._standard_object(
                     windows_pebinary_ext={'text': 'oui', 'sections': {}}
                 )),
                ('empty room item',
                 self._standard_object(
                     'windows-registry-key',
                     values={'0': {}, '1': {'text': 'oui'}}
                 )),
                ('room key with a leading zero',
                 self._standard_object(
                     'windows-registry-key', values={'01': {'text': 'oui'}}
                 )),
                ('room key that is no position',
                 self._standard_object(
                     windows_pebinary_ext={'sections': {'x': {'text': 'oui'}}}
                 )),
                ('values room as a list',
                 self._standard_object(
                     'windows-registry-key', values=[{'text': 'oui'}]
                 )),
                ('sections room as a list',
                 self._standard_object(
                     windows_pebinary_ext={'sections': [{'text': 'oui'}]}
                 )),
                ('empty windows_pebinary_ext',
                 self._standard_object(windows_pebinary_ext={})),
                ('uppercase name', self._standard_object(Text='oui')),
                ('two-character name', self._standard_object(ip='1.2.3.4')),
                ('two-character name in a room',
                 self._standard_object(
                     'windows-registry-key', values={'0': {'ip': '1.2.3.4'}}
                 )),
                ('opinion over 100',
                 self._standard_object('opinion', opinion=101)),
                ('author_ref to another type',
                 self._standard_object(
                     'note',
                     author_ref='indicator--91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f'
                 )),
                ('another extension type',
                 {
                     **self._standard_object(),
                     'extensions': {
                         MISP_PROPERTY_EXTENSION_ID: {
                             'extension_type': 'new-sdo', 'text': 'oui'
                         }
                     }
                 })):
            with self.subTest(case=case):
                self._assert_rejected(stix_object)

    def test_misp_type_schemas_accept_the_objects_the_export_writes(self):
        for stix_object in (
                self._misp_attribute(), self._misp_object(),
                self._misp_galaxy_cluster()):
            with self.subTest(type=stix_object['type']):
                self._assert_accepted(stix_object)

    def test_misp_type_schemas_reject_what_the_export_never_writes(self):
        for build in (
                self._misp_attribute, self._misp_object,
                self._misp_galaxy_cluster):
            type_name = build()['type']
            with self.subTest(type=type_name, case='unknown property'):
                stix_object = build()
                stix_object['unknown_property'] = 'oui'
                self._assert_rejected(stix_object)
            with self.subTest(type=type_name, case='no extension'):
                stix_object = build()
                stix_object['extensions'] = {
                    MISP_PROPERTY_EXTENSION_ID: {
                        'extension_type': 'property-extension'
                    }
                }
                self._assert_rejected(stix_object)
        with self.subTest(case='no attributes'):
            misp_object = self._misp_object()
            del misp_object['attributes']
            self._assert_rejected(misp_object)
        with self.subTest(case='empty attributes'):
            misp_object = self._misp_object()
            misp_object['attributes'] = []
            self._assert_rejected(misp_object)
        with self.subTest(case='unknown attribute field'):
            misp_object = self._misp_object()
            misp_object['attributes'][1]['distribution'] = 0
            self._assert_rejected(misp_object)
        with self.subTest(case='meta list of one'):
            galaxy_cluster = self._misp_galaxy_cluster()
            galaxy_cluster['meta']['kill_chain'] = ['tea:black']
            self._assert_rejected(galaxy_cluster)

    ############################################################################
    #                    STIX 2.1 OUTPUT AGAINST THE SCHEMAS                   #
    ############################################################################

    @staticmethod
    def _exported_test_events():
        # Every test event and attributes collection, exported to 2.1. A
        # getter takes its required arguments by name, the object name being
        # the one its own tests give; a getter needing another argument fails
        # here rather than going unchecked. The getters of a lone attribute or
        # object build parts of other events
        arguments = {'version': '2.1', 'name': '../../../../../../../../planted'}
        for name, getter in inspect.getmembers(test_events, inspect.isfunction):
            if not name.startswith('get_') or getter.__module__ != test_events.__name__:
                continue
            content = getter(
                *(
                    arguments[parameter.name] for parameter
                    in inspect.signature(getter).parameters.values()
                    if parameter.default is parameter.empty
                )
            )
            parser = MISPtoSTIX21Parser()
            if 'Event' in content:
                parser.parse_misp_event(content)
            elif name.startswith('get_attributes_collection'):
                parser.parse_misp_attributes(content)
            else:
                continue
            yield name, json.loads(parser.bundle.serialize())['objects']

    @staticmethod
    def _exported_collection_files():
        for kind in ('events', 'attributes', 'objects'):
            for index in (1, 2):
                filename = f'test_{kind}_collection_{index}.json'
                parser = MISPtoSTIX21Parser()
                parser.parse_json_file(_TESTS / filename)
                yield filename, json.loads(parser.bundle.serialize())['objects']

    def _misp_extension_examples(self):
        for path in sorted((_MISP_EXTENSION_SUITE / 'examples').glob('*.json')):
            content = self._load(path)
            yield path.name, content.get('objects', [content])

    @staticmethod
    def _extension_syntax_import_fixtures():
        # The malformed Extension Syntax fixtures are named otherwise: the
        # schema could not see all their defects anyway, such as a room key
        # past the end of its STIX list
        for name in dir(TestInternalSTIX21Bundles):
            if name.startswith('get_extension_syntax_bundle'):
                bundle = getattr(TestInternalSTIX21Bundles, name)()
                yield name, json.loads(bundle.serialize())['objects']

    def test_misp_extension_content_matches_the_schemas(self):
        # Standard objects are not checked against the STIX base schemas:
        # stix2 checks them already
        for source, stix_objects in (
                *self._exported_test_events(),
                *self._exported_collection_files(),
                *self._misp_extension_examples(),
                *self._extension_syntax_import_fixtures()):
            with self.subTest(source=source):
                self.assertEqual(
                    [
                        f"{stix_object['id']} {error}"
                        for stix_object in stix_objects
                        for error in self._misp_extension_errors(stix_object)
                    ],
                    []
                )


class TestSTIX21BundleMISPExtensions(TestSTIX21GenericExport):
    # Where a bundle carries the MISP Extensions its objects use, and the MISP
    # Project identity authoring them: each once, ahead of the event, or in a
    # collection the object, first using it
    _OTHER_EVENT_UUID = '3f8a6c1e-2b4d-4e9a-8c7f-5d1e0a9b6c24'

    def _carried_ids(self, stix_objects) -> list:
        return [
            stix_object['id'] for stix_object in stix_objects
            if stix_object['id'] in MISP_EXTENSION_OBJECT_IDS
        ]

    @staticmethod
    def _custom_attribute() -> dict:
        return get_event_with_stix2_custom_attributes()['Event']['Attribute'][0]

    def _two_events(self) -> tuple:
        # The first event uses the property extension; the second uses it
        # again, after a custom attribute it uses first
        second = get_event_with_mutex_object()
        second['Event'].update(
            {
                'uuid': self._OTHER_EVENT_UUID,
                'Attribute': [self._custom_attribute()]
            }
        )
        return get_event_with_vulnerability_object(), second

    def test_event_carries_them_ahead_of_its_grouping(self):
        event = get_event_with_vulnerability_object()
        event['Event']['Attribute'] = [self._custom_attribute()]
        self.parser.parse_misp_event(event)
        (identity, misp_identity, attribute_extension, property_extension,
         grouping, custom_attribute, vulnerability) = self.parser.stix_objects
        self.assertEqual(identity.id, grouping.created_by_ref)
        self._check_misp_extension_object(misp_identity, MISP_PROJECT_IDENTITY_ID)
        self._check_misp_extension_object(attribute_extension, MISP_ATTRIBUTE_EXTENSION_ID)
        self._check_misp_extension_object(property_extension, MISP_PROPERTY_EXTENSION_ID)
        self.assertEqual(custom_attribute.type, 'misp-attribute')
        self.assertIn(MISP_PROPERTY_EXTENSION_ID, vulnerability.extensions)
        self.assertEqual(
            grouping.object_refs, [custom_attribute.id, vulnerability.id]
        )

    def test_later_event_carries_its_first_uses_ahead_of_its_grouping(self):
        self.parser.parse_json_content(list(self._two_events()))
        (identity, misp_identity, property_extension, first_grouping,
         vulnerability, attribute_extension, second_grouping, custom_attribute,
         observed_data, mutex) = self.parser.stix_objects
        self.assertEqual(identity.type, 'identity')
        self._check_misp_extension_object(misp_identity, MISP_PROJECT_IDENTITY_ID)
        self._check_misp_extension_object(property_extension, MISP_PROPERTY_EXTENSION_ID)
        self._check_misp_extension_object(attribute_extension, MISP_ATTRIBUTE_EXTENSION_ID)
        self.assertEqual(first_grouping.object_refs, [vulnerability.id])
        self.assertEqual(
            second_grouping.object_refs,
            [custom_attribute.id, observed_data.id, mutex.id]
        )
        # Used again, and carried once
        self.assertIn(MISP_PROPERTY_EXTENSION_ID, mutex.extensions)

    def test_collection_carries_them_ahead_of_their_first_use(self):
        misp_objects = (
            *get_event_with_employee_object()['Event']['Object'],
            *get_event_with_custom_objects()['Event']['Object'][:1],
            *get_event_with_vulnerability_object()['Event']['Object']
        )
        self.parser.parse_misp_objects(
            [{'Object': misp_object} for misp_object in misp_objects]
        )
        (employee, misp_identity, object_extension, custom_object,
         property_extension, vulnerability) = self.parser.stix_objects
        self.assertEqual(employee.type, 'identity')
        self._check_misp_extension_object(misp_identity, MISP_PROJECT_IDENTITY_ID)
        self._check_misp_extension_object(object_extension, MISP_OBJECT_EXTENSION_ID)
        self.assertEqual(custom_object.type, 'misp-object')
        self._check_misp_extension_object(property_extension, MISP_PROPERTY_EXTENSION_ID)
        self.assertIn(MISP_PROPERTY_EXTENSION_ID, vulnerability.extensions)

    def test_each_goes_once_per_streamed_or_in_memory_collection(self):
        expected = [
            MISP_PROJECT_IDENTITY_ID, MISP_PROPERTY_EXTENSION_ID,
            MISP_ATTRIBUTE_EXTENSION_ID
        ]
        with TemporaryDirectory() as tmp_dir:
            input_files = []
            for index, event in enumerate(self._two_events()):
                input_file = Path(tmp_dir) / f'event_{index}.json'
                input_file.write_text(json.dumps(event), encoding='utf-8')
                input_files.append(input_file)
            for in_memory in (False, True):
                with self.subTest(in_memory=in_memory):
                    output_file = Path(tmp_dir) / f'bundle_{in_memory}.json'
                    misp_collection_to_stix2(
                        *input_files, version='2.1', in_memory=in_memory,
                        single_output=True, output_name=output_file
                    )
                    stix_objects = json.loads(
                        output_file.read_text(encoding='utf-8')
                    )['objects']
                    self.assertEqual(self._carried_ids(stix_objects), expected)

    def test_each_goes_once_with_one_parser_over_several_inputs(self):
        # Each input's objects fetched apart, as MISP core assembles its
        # export from one parser over all its inputs
        first, second = self._two_events()
        self.parser.parse_json_content(first)
        first_objects = self.parser.fetch_stix_objects
        self.parser.parse_json_content(second)
        second_objects = self.parser.fetch_stix_objects
        self.assertEqual(
            self._carried_ids(first_objects),
            [MISP_PROJECT_IDENTITY_ID, MISP_PROPERTY_EXTENSION_ID]
        )
        self.assertEqual(
            [stix_object.type for stix_object in second_objects],
            [
                'extension-definition', 'grouping', 'misp-attribute',
                'observed-data', 'mutex'
            ]
        )
        self._check_misp_extension_object(second_objects[0], MISP_ATTRIBUTE_EXTENSION_ID)

    def test_bundle_with_no_misp_content_carries_none(self):
        event = get_event_with_campaign_name_attribute()
        with self.subTest('event'):
            self.parser.parse_misp_event(event)
            self.assertEqual(
                [stix_object.type for stix_object in self.parser.bundle.objects],
                ['identity', 'grouping', 'campaign']
            )
        with self.subTest('collection'):
            self.parser.parse_misp_attributes(event['Event']['Attribute'])
            self.assertEqual(
                [stix_object.type for stix_object in self.parser.bundle.objects],
                ['campaign']
            )

    def test_organisation_with_the_misp_project_uuid_keeps_its_identity(self):
        # The bundle keeps one identity per id: the first one written wins
        event = get_event_with_vulnerability_object()
        event['Event']['Orgc'] = {
            'name': 'CIRCL', 'uuid': MISP_PROJECT_IDENTITY_ID.split('--')[1]
        }
        with self.subTest('organisation first'):
            self.parser.parse_misp_event(event)
            identity, property_extension, grouping, _ = self.parser.stix_objects
            self.assertEqual(
                (identity.id, identity.name), (MISP_PROJECT_IDENTITY_ID, 'CIRCL')
            )
            self._check_misp_extension_object(property_extension, MISP_PROPERTY_EXTENSION_ID)
            self.assertEqual(grouping.created_by_ref, MISP_PROJECT_IDENTITY_ID)
        with self.subTest('MISP Project identity first'):
            earlier = get_event_with_custom_objects()
            earlier['Event']['uuid'] = self._OTHER_EVENT_UUID
            parser = MISPtoSTIX21Parser()
            parser.parse_json_content([earlier, event])
            misp_identity, = (
                stix_object for stix_object in parser.stix_objects
                if stix_object.id == MISP_PROJECT_IDENTITY_ID
            )
            self._check_misp_extension_object(misp_identity, MISP_PROJECT_IDENTITY_ID)

    def test_object_refused_for_the_custom_record_uses_none_of_its_extensions(self):
        # A process whose pid is not canonical holds its name and its pid in
        # the property extension, and having nothing else, goes out whole as
        # the custom object
        event = get_event_with_process_object()
        misp_object = event['Event']['Object'][0]
        misp_object['Attribute'] = [
            attribute for attribute in misp_object['Attribute']
            if attribute['object_relation'] in ('pid', 'name')
        ]
        misp_object['Attribute'][0]['value'] = '0x1f'
        self.parser.parse_misp_event(event)
        self.assertEqual(
            [stix_object.type for stix_object in self.parser.stix_objects],
            [
                'identity', 'identity', 'extension-definition', 'grouping',
                'misp-object'
            ]
        )
        self.assertEqual(
            self._carried_ids(self.parser.stix_objects),
            [MISP_PROJECT_IDENTITY_ID, MISP_OBJECT_EXTENSION_ID]
        )

    def test_indicator_uses_the_property_extension_its_pattern_compares(self):
        # A comparison at an extension path uses the extension, a value
        # holding the same text does not
        extension = f"extensions.'{MISP_PROPERTY_EXTENSION_ID}'"
        escaped = extension.replace("'", "\\'")
        for pattern, carried in (
                (f"[file:{extension}.text = 'oui']",
                 [MISP_PROJECT_IDENTITY_ID, MISP_PROPERTY_EXTENSION_ID]),
                (f"[file:name = '{escaped}']", [])):
            with self.subTest(pattern=pattern):
                parser = MISPtoSTIX21Parser()
                parser.parse_misp_attributes([])
                indicator = Indicator(
                    pattern=pattern, pattern_type='stix',
                    valid_from='2020-10-25T16:22:00.000Z'
                )
                parser._append_SDO_without_refs(indicator)
                self.assertEqual(
                    [stix_object.id for stix_object in parser.stix_objects],
                    [*carried, indicator.id]
                )


class TestSTIX21EventExport(TestSTIX21GenericExport):
    def _check_analyst_note(self, stix_object, misp_layer):
        self.assertEqual(
            stix_object.id, f"note--{misp_layer['uuid']}"
        )
        self.assertEqual(stix_object.content, misp_layer['note'])
        self.assertEqual(stix_object.lang, misp_layer['language'])
        self.assertEqual(
            stix_object.authors, [misp_layer['authors']]
        )
        self.assertEqual(
            stix_object.created,
            self._datetime_from_str(misp_layer['created'])
        )
        self.assertEqual(
            stix_object.modified,
            self._datetime_from_str(misp_layer['modified'])
        )
        self.assertEqual(
            stix_object.labels, ['misp:context-layer="Analyst Note"']
        )

    def _check_analyst_opinion(self, stix_object, misp_layer, opinion):
        self.assertEqual(
            stix_object.id, f"opinion--{misp_layer['uuid']}"
        )
        self.assertEqual(stix_object.opinion, opinion)
        self.assertEqual(
            self._misp_extension(stix_object)['opinion'],
            int(misp_layer['opinion'])
        )
        self.assertEqual(stix_object.explanation, misp_layer['comment'])
        self.assertEqual(stix_object.authors, [misp_layer['authors']])
        self.assertEqual(
            stix_object.created,
            self._datetime_from_str(misp_layer['created'])
        )
        self.assertEqual(
            stix_object.modified,
            self._datetime_from_str(misp_layer['modified'])
        )
        self.assertEqual(
            stix_object.labels, ['misp:context-layer="Analyst Opinion"']
        )

    def _check_attribute_confidence_tags(self, stix_object, attribute):
        self.assertEqual(
            stix_object.confidence,
            self.parser._mapping.confidence_tags(
                attribute['Tag'][-1]['name']
            )
        )
        self.assertEqual(stix_object.labels[-2:], [tag['name'] for tag in attribute['Tag'][1:]])

    def _check_object_confidence_tags(self, stix_object, misp_object):
        self.assertEqual(
            stix_object.confidence,
            self.parser._mapping.confidence_tags(
                misp_object['Attribute'][2]['Tag'][0]['name']
            )
        )
        # An object's tags are written in the order its attributes carry
        # them, whatever the hash seed of the run
        self.assertEqual(
            stix_object.labels[-2:],
            [attribute['Tag'][0]['name'] for attribute in misp_object['Attribute'][1:3]]
        )

    def _check_opinion_features(self, opinion, sighting, *object_ids):
        self.assertEqual(opinion.type, 'opinion')
        self.assertEqual(opinion.id, f"opinion--{sighting['uuid']}")
        timestamp = sighting['date_sighting']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self._assert_multiple_equal(opinion.created, opinion.modified, timestamp)
        self.assertEqual(opinion.object_refs, list(object_ids))
        self.assertEqual(opinion.authors, [sighting['Organisation']['name']])
        self.assertEqual(opinion.explanation, "False positive Sighting")
        self.assertEqual(opinion.opinion, "strongly-disagree")
        self.assertEqual(
            self._misp_extension(opinion)['author_ref'],
            f"identity--{sighting['Organisation']['uuid']}"
        )

    def _test_base_event(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        stix_objects = self._check_bundle_features(3)
        self._check_spec_versions(stix_objects)
        identity, grouping, note = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_ref = self._check_grouping_features(grouping, identity_id)[0]
        self.assertEqual(note.type, 'note')
        self._assert_multiple_equal(note.id, object_ref, f"note--{event['uuid']}")
        self.assertEqual(note.created_by_ref, identity_id)
        self.assertEqual(note.created, timestamp)
        self.assertEqual(note.modified, timestamp)
        self.assertEqual(
            note.content,
            "This MISP Event is empty and contains no attribute, object, galaxy or tag."
        )
        self.assertEqual(note.object_refs, [grouping.id])

    def _test_event_with_analyst_data(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        src_attribute, dst_attribute = self.parser._misp_event.attributes
        misp_object = self.parser._misp_event.objects[0]
        stix_objects = self._check_bundle_features(22)
        self._check_spec_versions(stix_objects)
        identity, grouping, *stix_objects = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        for stix_object, object_ref in zip(stix_objects, object_refs):
            self.assertEqual(stix_object.id, object_ref)
        (attr_od, _, _, attr_indicator, attr_opinion, observed_data, _,
         _, obs_data_note, obj_od, _, obj_indicator, obj_opinion, obj_attr_note,
         report, report_opinion, attr_relationship, relationship,
         obj_relationship, event_note) = stix_objects
        self.assertEqual(attr_opinion.object_refs, [attr_od.id, attr_indicator.id])
        self._assert_multiple_equal(
            attr_od.id, relationship.target_ref, attr_relationship.target_ref,
            f"observed-data--{src_attribute['uuid']}"
        )
        attribute_opinion = src_attribute['Opinion'][0]
        self._check_analyst_opinion(attr_opinion, attribute_opinion, 'strongly-agree')
        self._assert_multiple_equal(
            observed_data.id, obs_data_note.object_refs[0],
            f"observed-data--{dst_attribute['uuid']}"
        )
        attribute_note = dst_attribute['Note'][0]
        self._check_analyst_note(obs_data_note, attribute_note)
        self._assert_multiple_equal(
            obj_opinion.object_refs, obj_attr_note.object_refs,
            [obj_od.id, obj_indicator.id]
        )
        self._assert_multiple_equal(
            obj_od.id, relationship.source_ref, obj_relationship.target_ref,
            f"observed-data--{misp_object['uuid']}"
        )
        object_opinion = misp_object['Opinion'][0]
        self._check_analyst_opinion(obj_opinion, object_opinion, 'neutral')
        object_attribute_note = misp_object['Attribute'][0]['Note'][0]
        self._check_analyst_note(obj_attr_note, object_attribute_note)
        event_report = self.parser._misp_event.event_reports[0]
        self._assert_multiple_equal(
            report.id, report_opinion.object_refs[0],
            f"note--{event_report['uuid']}"
        )
        self.assertEqual(report.labels, ['misp:data-layer="Event Report"'])
        event_report_opinion = event_report['Opinion'][0]
        self._check_analyst_opinion(report_opinion, event_report_opinion, 'agree')
        self.assertEqual(relationship.relationship_type, 'downloaded-from')
        self.assertEqual(attr_relationship.source_ref, attr_indicator.id)
        self.assertEqual(obj_relationship.source_ref, obj_indicator.id)
        self._assert_multiple_equal(
            attr_relationship.relationship_type,
            obj_relationship.relationship_type,
            'based-on'
        )
        self._check_analyst_note(event_note, self.parser._misp_event.notes[0])

    @staticmethod
    def _get_event_with_analyst_data_on_custom_records():
        # The first attribute and the object, of a type and a template no
        # STIX object maps, go out as custom objects with their analyst data
        event = get_event_with_analyst_data()
        event['Event']['Attribute'][0]['type'] = 'comment'
        event['Event']['Object'][0]['name'] = 'unmapped-template'
        return event

    def _test_event_with_analyst_data_on_custom_records(self, event):
        self.parser.parse_misp_event(event)
        self.assertEqual(self.parser.errors, {})
        attribute = self.parser._misp_event.attributes[0]
        misp_object = self.parser._misp_event.objects[0]
        opinions = {
            stix_object.object_refs[0]: stix_object
            for stix_object in self.parser.stix_objects
            if stix_object.type == 'opinion'
        }
        for custom_id, misp_opinion in (
                (f"misp-attribute--{attribute['uuid']}",
                 attribute['Opinion'][0]),
                (f"misp-object--{misp_object['uuid']}",
                 misp_object['Opinion'][0])):
            with self.subTest(custom_id=custom_id):
                opinion = opinions[custom_id]
                self.assertEqual(opinion.id, f"opinion--{misp_opinion['uuid']}")
                self.assertEqual(
                    self._misp_extension(opinion)['opinion'],
                    int(misp_opinion['opinion'])
                )

    def _test_event_with_sightings_and_references_on_custom_records(self, event):
        # The `misp-*` types are registered, and none is a custom type: a
        # Sighting, an Opinion, a Relationship and a Bundle refer to them
        # with no `allow_custom`
        self.parser.parse_misp_event(event)
        self.assertEqual(self.parser.errors, {})
        attribute_id = f"misp-attribute--{self.parser._misp_event.attributes[0]['uuid']}"
        object_id = f"misp-object--{self.parser._misp_event.objects[0]['uuid']}"
        references = defaultdict(list)
        for stix_object in self.parser.stix_objects:
            if stix_object.type == 'sighting':
                references['sighting'].append(stix_object.sighting_of_ref)
            elif stix_object.type == 'opinion':
                references['opinion'].extend(stix_object.object_refs)
            elif stix_object.type == 'relationship':
                references['relationship'].append(
                    (stix_object.source_ref, stix_object.target_ref)
                )
        self.assertEqual(
            references,
            {
                'sighting': [attribute_id] * 2,
                'opinion': [attribute_id] * 2,
                'relationship': [(object_id, attribute_id)]
            }
        )
        Bundle(*self.parser.stix_objects)

    def _test_event_with_attribute_confidence_tags(self, event):
        tlp_tag, *confidence_tags = event['Tag']
        domain, campaign_name, vulnerability_attribute, AS = event['Attribute']
        self.parser.parse_misp_event(event)
        stix_objects = self._check_bundle_features(11)
        self._check_spec_versions(stix_objects)
        (_, grouping, observed_data1, _, indicator, campaign, vulnerability,
         observed_data2, _, relationship, marking) = stix_objects
        self.assertEqual(
            grouping.confidence,
            self.parser._mapping.confidence_tags(confidence_tags[1]['name'])
        )
        self.assertEqual(grouping.labels[-2:], [tag['name'] for tag in confidence_tags])
        self._assert_multiple_equal(
            [marking.id], grouping.object_marking_refs,
            observed_data1.object_marking_refs, campaign.object_marking_refs,
            vulnerability.object_marking_refs, observed_data2.object_marking_refs
        )
        self.assertEqual(
            f'{marking.definition_type}:{marking.definition[marking.definition_type]}',
            tlp_tag['name']
        )
        self._check_attribute_confidence_tags(observed_data1, domain)
        self._check_attribute_confidence_tags(campaign, campaign_name)
        self._check_attribute_confidence_tags(vulnerability, vulnerability_attribute)
        self._check_attribute_confidence_tags(observed_data2, AS)
        self.assertEqual(relationship.relationship_type, 'based-on')
        self.assertEqual(relationship.source_ref, indicator.id)
        self.assertEqual(relationship.target_ref, observed_data1.id)

    def _test_event_with_escaped_characters(self, event):
        *initial_attributes, _ = deepcopy(event['Attribute'])
        misp_objects = deepcopy(event['Object'])
        self.parser.parse_misp_event(event)
        *attributes, email_message_id = self.parser._misp_event.attributes
        # The network-connection object, both its addresses failing
        # validation, holds no attribute for a misp-object to carry
        stix_objects = self._check_bundle_features(141)
        indicators = [obj for obj in stix_objects if obj.type == 'indicator']
        email_message_id_indicator = indicators.pop(19)
        self._check_spec_versions(stix_objects)
        self._check_event_with_escaped_characters(
            indicators, initial_attributes, attributes, misp_objects
        )
        self.assertIn(email_message_id.uuid, email_message_id_indicator.id)

    def _test_event_with_event_report(self, event):
        orgc = event['Orgc']
        event_report = event['EventReport'][0]
        self.parser.parse_misp_event(event)
        stix_objects = self._check_bundle_features(16)
        self._check_spec_versions(stix_objects)
        identity, grouping, *stix_objects = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        for stix_object, object_ref in zip(stix_objects, object_refs):
            self.assertEqual(stix_object.id, object_ref)
        (observed_data1, _, _, indicator1, observed_data2, _, _,
         observed_data3, _, _, indicator2, note, *_) = stix_objects
        self.assertEqual(note.id, f"note--{event_report['uuid']}")
        self.assertEqual(note.abstract, event_report['name'])
        timestamp = event_report['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self._assert_multiple_equal(note.created, note.modified, timestamp)
        self.assertEqual(note.content, event_report['content'])
        object_refs = note.object_refs
        self.assertEqual(len(object_refs), 5)
        object_ids = {
            observed_data1.id, indicator1.id, observed_data2.id,
            observed_data3.id, indicator2.id
        }
        self.assertEqual(set(object_refs), object_ids)

    def _test_event_with_object_confidence_tags(self, event):
        tlp_tag, *confidence_tags = event['Tag']
        self.parser.parse_misp_event(event)
        ip_port, course_of_action, asn = self.parser._misp_event.objects
        stix_objects = self._check_bundle_features(11)
        self._check_spec_versions(stix_objects)
        _, grouping, observed_data1, *_, coa, observed_data2, _, _, marking = stix_objects
        self._assert_multiple_equal(
            grouping.confidence,
            self.parser._mapping.confidence_tags(confidence_tags[1]['name'])
        )
        self.assertEqual(grouping.labels[-2:], [tag['name'] for tag in confidence_tags])
        self._assert_multiple_equal(
            [marking.id], grouping.object_marking_refs,
            observed_data1.object_marking_refs, coa.object_marking_refs,
            observed_data2.object_marking_refs
        )
        self.assertEqual(
            f'{marking.definition_type}:{marking.definition[marking.definition_type]}',
            tlp_tag['name']
        )
        self._check_object_confidence_tags(observed_data1, ip_port)
        self._check_object_confidence_tags(coa, course_of_action)
        self._check_object_confidence_tags(observed_data2, asn)

    def _test_event_with_sightings(self, event):
        orgc = event['Orgc']
        attribute1, attribute2 = event['Attribute']
        sightings1 = attribute1['Sighting']
        sightings2 = attribute2['Sighting']
        self.parser.parse_misp_event(event)
        stix_objects = self._check_bundle_features(20)
        self._check_spec_versions(stix_objects)
        identity, identity1, identity2, identity3, identity4, grouping, *stix_objects = stix_objects
        identities = (identity1, identity2, identity3, identity4)
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        for stix_object, object_ref in zip(stix_objects, object_refs):
            self.assertEqual(stix_object.id, object_ref)
        self._check_identities_from_sighting(
            identities,
            tuple(f"identity--{sighting['Organisation']['uuid']}" for sighting in sightings1),
            tuple(sighting['Organisation']['name'] for sighting in sightings2)
        )
        (observed_data1, _, sighting1, sighting2, opinion1, opinion2,
         observed_data2, _, indicator, sighting3, opinion3, sighting4,
         opinion4, _) = stix_objects
        self._check_sighting_features(
            sighting1, sightings1[0], observed_data1.id, identity1.id
        )
        self.assertEqual(sighting1.description, sightings1[0]['source'])
        self._check_sighting_features(
            sighting2, sightings1[1], observed_data1.id, identity2.id
        )
        self._check_opinion_features(
            opinion1, sightings1[2], observed_data1.id
        )
        self._check_opinion_features(
            opinion2, sightings1[3], observed_data1.id
        )
        self._check_sighting_features(
            sighting3, sightings2[0], indicator.id, identity1.id, observed_data2.id
        )
        self._check_opinion_features(
            opinion3, sightings2[1], observed_data2.id, indicator.id
        )
        self._check_sighting_features(
            sighting4, sightings2[2], indicator.id, identity3.id, observed_data2.id
        )
        self._check_opinion_features(
            opinion4, sightings2[3], observed_data2.id, indicator.id
        )

    def _test_event_with_tags(self, event):
        self.parser.parse_misp_event(event)
        stix_objects = self._check_bundle_features(4)
        self._check_spec_versions(stix_objects)
        _, _, _, marking = stix_objects
        self.assertEqual(marking.definition_type, 'tlp')
        self.assertEqual(marking.definition['tlp'], 'white')
        self.assertFalse(hasattr(marking, 'extensions') and marking.extensions)

    def _test_event_with_tlp2_tags(self, event):
        self.parser.parse_misp_event(event)
        bundle = self.parser.bundle
        markings = [o for o in bundle.objects if o.type == 'marking-definition']
        grouping = next(o for o in bundle.objects if o.type == 'grouping')
        marking_ids = {m.id: m for m in markings}
        clear_id = 'marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487'
        amber_strict_id = 'marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003'
        self.assertIn(clear_id, marking_ids)
        self.assertIn(amber_strict_id, marking_ids)
        self.assertEqual(marking_ids[clear_id].name, 'TLP:CLEAR')
        self.assertEqual(marking_ids[amber_strict_id].name, 'TLP:AMBER+STRICT')
        self.assertIn(clear_id, grouping.object_marking_refs)
        self.assertIn(amber_strict_id, grouping.object_marking_refs)
        grouping_labels = getattr(grouping, 'labels', []) or []
        self.assertNotIn('tlp:clear', grouping_labels)
        self.assertNotIn('tlp:amber+strict', grouping_labels)
        extension_id = (
            'extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d'
        )
        for marking_id, tlp_value in (
            (clear_id, 'clear'), (amber_strict_id, 'amber+strict')
        ):
            extensions = marking_ids[marking_id].extensions
            self.assertIn(extension_id, extensions)
            extension = extensions[extension_id]
            self.assertEqual(extension['extension_type'], 'property-extension')
            self.assertEqual(extension['tlp_2_0'], tlp_value)
        clear_count = sum(1 for m in markings if m.id == clear_id)
        self.assertEqual(clear_count, 1)
        observed = next(
            (o for o in bundle.objects if o.type == 'observed-data'), None
        )
        self.assertIsNotNone(observed)
        self.assertIn(clear_id, observed.object_marking_refs)
        extension_objects = [
            o for o in bundle.objects if o.type == 'extension-definition'
        ]
        self.assertEqual(extension_objects, [])

    def _test_published_event(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        stix_objects = self._check_bundle_features(3)
        self._check_spec_versions(stix_objects)
        identity, report, _ = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        self._check_report_features(report, event, identity_id, timestamp)
        publish_timestamp = event['publish_timestamp']
        if not isinstance(publish_timestamp, datetime):
            publish_timestamp = self._datetime_from_timestamp(publish_timestamp)
        self.assertEqual(report.published, publish_timestamp)


class TestSTIX21JSONEventExport(TestSTIX21EventExport):
    def test_base_event(self):
        event = get_base_event()
        self._test_base_event(event['Event'])

    def test_event_with_analyst_data(self):
        event = get_event_with_analyst_data()
        self._test_event_with_analyst_data(event['Event'])

    def test_event_with_analyst_data_on_custom_records(self):
        event = self._get_event_with_analyst_data_on_custom_records()
        self._test_event_with_analyst_data_on_custom_records(event['Event'])

    def test_event_with_sightings_and_references_on_custom_records(self):
        event = get_event_with_sightings_and_references_on_custom_records()
        self._test_event_with_sightings_and_references_on_custom_records(
            event['Event']
        )

    def test_event_with_attribute_confidence_tags(self):
        event = get_event_with_attribute_confidence_tags()
        self._test_event_with_attribute_confidence_tags(event['Event'])

    def test_event_with_escaped_characters(self):
        event = get_event_with_escaped_values_v21()
        self._test_event_with_escaped_characters(event['Event'])

    def test_event_with_event_report(self):
        event = get_event_with_event_report()
        self._test_event_with_event_report(event['Event'])

    def test_event_with_object_confidence_tags(self):
        event = get_event_with_object_confidence_tags()
        self._test_event_with_object_confidence_tags(event['Event'])

    def test_event_with_sightings(self):
        event = get_event_with_sightings()
        self._test_event_with_sightings(event['Event'])

    def test_event_with_tags(self):
        event = get_event_with_tags()
        self._test_event_with_tags(event['Event'])

    def test_event_with_tlp2_tags(self):
        event = get_event_with_tlp2_tags()
        self._test_event_with_tlp2_tags(event['Event'])

    def test_published_event(self):
        event = get_published_event()
        self._test_published_event(event['Event'])


class TestSTIX21MISPEventExport(TestSTIX21EventExport):
    def test_base_event(self):
        event = get_base_event()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_base_event(misp_event)

    def test_event_with_analyst_data(self):
        event = get_event_with_analyst_data()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_analyst_data(misp_event)

    def test_event_with_analyst_data_on_custom_records(self):
        event = self._get_event_with_analyst_data_on_custom_records()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_analyst_data_on_custom_records(misp_event)

    def test_event_with_sightings_and_references_on_custom_records(self):
        event = get_event_with_sightings_and_references_on_custom_records()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_sightings_and_references_on_custom_records(
            misp_event
        )

    def test_event_with_attribute_confidence_tags(self):
        event = get_event_with_attribute_confidence_tags()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_attribute_confidence_tags(misp_event)

    def test_event_with_escaped_characters(self):
        event = get_event_with_escaped_values_v21()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_escaped_characters(misp_event)

    def test_event_with_event_report(self):
        event = get_event_with_event_report()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_event_report(misp_event)

    def test_event_with_object_confidence_tags(self):
        event = get_event_with_object_confidence_tags()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_object_confidence_tags(misp_event)

    def test_event_with_sightings(self):
        event = get_event_with_sightings()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_sightings(misp_event)

    def test_event_with_tags(self):
        event = get_event_with_tags()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_tags(misp_event)

    def test_published_event(self):
        event = get_published_event()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_published_event(misp_event)


class TestSTIX21AttributesExport(TestSTIX21GenericExport):
    _http_features = ('request_method', "request_header.'User-Agent'")
    _http_prefix = f"network-traffic:extensions.'http-request-ext'"

    def _check_as_observable_attribute(self, attribute, autonomous_system, object_ref):
        self._assert_multiple_equal(
            autonomous_system.id, object_ref, f"autonomous-system--{attribute.uuid}"
        )
        self.assertEqual(autonomous_system.type, 'autonomous-system')
        self.assertEqual(autonomous_system.number, int(attribute.value))

    def _check_attachment_observable_attribute(self, attribute, observables, object_refs):
        file_object, artifact_object = observables
        file_ref, artifact_ref = object_refs
        self._assert_multiple_equal(
            file_object.id, file_ref, f"file--{attribute['uuid']}"
        )
        self.assertEqual(file_object.type, 'file')
        self.assertEqual(file_object.name, attribute['value'])
        self._assert_multiple_equal(
            file_object.content_ref, artifact_object.id,
            artifact_ref, f"artifact--{attribute['uuid']}"
        )
        self.assertEqual(artifact_object.type, 'artifact')
        data = attribute['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(artifact_object.payload_bin, data)

    def _check_domain_observable_attribute(self, attribute, domain, object_ref):
        self._assert_multiple_equal(
            domain.id, object_ref, f"domain-name--{attribute['uuid']}"
        )
        self.assertEqual(domain.type, 'domain-name')
        self.assertEqual(domain.value, attribute['value'])

    def _check_domain_ip_observable_attribute(self, attribute, observables, object_refs):
        domain_value, ip_value = attribute['value'].split('|')
        domain, address = observables
        domain_ref, address_ref = object_refs
        self._assert_multiple_equal(
            domain.id, domain_ref, f"domain-name--{attribute['uuid']}"
        )
        self.assertEqual(domain.type, 'domain-name')
        self.assertEqual(domain.value, domain_value)
        self._assert_multiple_equal(
            domain.resolves_to_refs[0], address.id,
            address_ref, f"ipv4-addr--{attribute['uuid']}"
        )
        self.assertEqual(address.type, 'ipv4-addr')
        self.assertEqual(address.value, ip_value)

    def _check_email_attachment_observable_attribute(self, attribute, observables, object_refs):
        email_ref, file_ref = object_refs
        email, _file = observables
        self._assert_multiple_equal(
            email.id, email_ref, f"email-message--{attribute['uuid']}"
        )
        self.assertEqual(email.type, 'email-message')
        self.assertEqual(email.is_multipart, True)
        body = email.body_multipart[0]
        self.assertEqual(
            body.content_disposition,
            f"attachment; filename='{attribute['value']}'"
        )
        self._assert_multiple_equal(
            body.body_raw_ref, _file.id, file_ref, f"file--{attribute['uuid']}"
        )
        self.assertEqual(_file.name, attribute['value'])

    def _check_email_body_observable_attribute(self, attribute, email_message, object_ref):
        self._assert_multiple_equal(
            email_message.id, object_ref, f"email-message--{attribute['uuid']}"
        )
        self.assertEqual(email_message.type, 'email-message')
        self.assertEqual(email_message.is_multipart, False)
        self.assertEqual(email_message.body, attribute['value'])

    def _check_email_destination_observable_attribute(self, attribute, observables, object_refs):
        message, address = observables
        message_ref, address_ref = object_refs
        self._assert_multiple_equal(
            message.id, message_ref, f"email-message--{attribute['uuid']}"
        )
        self.assertEqual(message.type, 'email-message')
        self.assertEqual(message.is_multipart, False)
        self._assert_multiple_equal(
            message.to_refs[0], address.id, address_ref,
            f"email-addr--{attribute['uuid']}"
        )
        self._check_email_address(address, attribute['value'])

    def _check_email_header_observable_attribute(self, attribute, email_message, object_ref):
        self._assert_multiple_equal(
            email_message.id, object_ref, f"email-message--{attribute['uuid']}"
        )
        self.assertEqual(email_message.type, 'email-message')
        self.assertEqual(email_message.is_multipart, False)
        self.assertEqual(email_message.received_lines, [attribute['value']])

    def _check_email_message_id_observable_attribute(self, attribute, email_message, object_ref):
        self._assert_multiple_equal(
            email_message.id, object_ref, f"email-message--{attribute['uuid']}"
        )
        self.assertEqual(email_message.type, 'email-message')
        self.assertEqual(email_message.is_multipart, False)
        self.assertEqual(email_message.message_id, attribute['value'])

    def _check_email_observable_attribute(self, attribute, email_address, object_ref):
        self._assert_multiple_equal(
            email_address.id, object_ref, f"email-addr--{attribute['uuid']}"
        )
        self._check_email_address(email_address, attribute['value'])

    def _check_email_reply_to_observable_attribute(self, attribute, email_message, object_ref):
        self._assert_multiple_equal(
            email_message.id, object_ref, f"email-message--{attribute['uuid']}"
        )
        self.assertEqual(email_message.type, 'email-message')
        self.assertEqual(email_message.is_multipart, False)
        self.assertEqual(
            email_message.additional_header_fields['Reply-To'], attribute['value']
        )

    def _check_email_source_observable_attribute(self, attribute, observables, object_refs):
        message, address = observables
        message_ref, address_ref = object_refs
        self._assert_multiple_equal(
            message.id, message_ref, f"email-message--{attribute['uuid']}"
        )
        self.assertEqual(message.type, 'email-message')
        self.assertEqual(message.is_multipart, False)
        self._assert_multiple_equal(
            message.from_ref, address.id, address_ref,
            f"email-addr--{attribute['uuid']}"
        )
        self._check_email_address(address, attribute['value'])

    def _check_email_subject_observable_attribute(self, attribute, email_message, object_ref):
        self._assert_multiple_equal(
            email_message.id, object_ref, f"email-message--{attribute['uuid']}"
        )
        self.assertEqual(email_message.type, 'email-message')
        self.assertEqual(email_message.is_multipart, False)
        self.assertEqual(email_message.subject, attribute['value'])

    def _check_email_x_mailer_observable_attribute(self, attribute, email_message, object_ref):
        self._assert_multiple_equal(
            email_message.id, object_ref, f"email-message--{attribute['uuid']}"
        )
        self.assertEqual(email_message.type, 'email-message')
        self.assertEqual(email_message.is_multipart, False)
        self.assertEqual(
            email_message.additional_header_fields['X-Mailer'], attribute['value']
        )

    def _check_filename_observable_attribute(self, attribute, file_object, object_ref):
        self._assert_multiple_equal(
            file_object.id, object_ref, f"file--{attribute['uuid']}"
        )
        self.assertEqual(file_object.type, 'file')
        self.assertEqual(file_object.name, attribute['value'])

    def _check_github_username_observable_attribute(self, attribute, account, object_ref):
        self._assert_multiple_equal(
            account.id, object_ref, f"user-account--{attribute['uuid']}"
        )
        self.assertEqual(account.type, 'user-account')
        self.assertEqual(account.account_type, 'github')
        self.assertEqual(account.account_login, attribute['value'])

    def _check_hash_composite_indicator_attribute(self, attribute, indicator):
        filename, hash_value = attribute['value'].split('|')
        hash_type = self.parser._mapping.hash_pattern_mapping(
            self.parser._define_hash_type(attribute['type'].split('|')[1])
        )
        filename_pattern = f"file:name = '{filename}'"
        hash_pattern = f"file:hashes.{self.parser._quote_segment(hash_type)} = '{hash_value}'"
        self.assertEqual(indicator.pattern, f"[{filename_pattern} AND {hash_pattern}]")

    def _check_hash_composite_observable_attribute(self, grouping_ref, observed_data, observable, attribute):
        self._assert_multiple_equal(
            observable.id, grouping_ref, observed_data['object_refs'][0],
            f"file--{attribute['uuid']}"
        )
        self.assertEqual(observable.type, 'file')
        filename, hash_value = attribute['value'].split('|')
        self.assertEqual(observable.name, filename)
        hash_type = self.hash_types_mapping(attribute['type'].split('|')[1])
        hashes = observable.hashes
        if hash_type in hashes:
            self.assertEqual(hashes[hash_type], hash_value)
        else:
            self.assertEqual(hashes[hash_type.replace('-', '')], hash_value)

    def _check_hash_indicator_attribute(self, attribute, indicator):
        hash_type = self.parser._mapping.hash_pattern_mapping(
            self.parser._define_hash_type(attribute['type'])
        )
        self.assertEqual(
            indicator.pattern,
            f"[file:hashes.{self.parser._quote_segment(hash_type)} = '{attribute['value']}']"
        )

    def _check_hash_observable_attribute(self, grouping_ref, observed_data, observable, attribute):
        self._assert_multiple_equal(
            observable.id, grouping_ref, observed_data['object_refs'][0],
            f"file--{attribute['uuid']}"
        )
        self.assertEqual(observable.type, 'file')
        hash_type = self.hash_types_mapping(attribute['type'])
        hashes = observable.hashes
        if hash_type in hashes:
            self.assertEqual(hashes[hash_type], attribute['value'])
        else:
            self.assertEqual(hashes[hash_type.replace('-', '')], attribute['value'])

    def _check_hostname_observable_attribute(self, attribute, domain, object_ref):
        self._assert_multiple_equal(
            domain.id, object_ref, f"domain-name--{attribute['uuid']}"
        )
        self.assertEqual(domain.type, 'domain-name')
        self.assertEqual(domain.value, attribute['value'])

    def _check_hostname_port_observable_attribute(self, attribute, observables, object_refs):
        domain, network_traffic = observables
        hostname_ref, network_traffic_ref = object_refs
        self._assert_multiple_equal(
            domain.id, hostname_ref, network_traffic.dst_ref,
            f"domain-name--{attribute['uuid']}"
        )
        self.assertEqual(domain.type, 'domain-name')
        hostname, port = attribute['value'].split('|')
        self.assertEqual(domain.value, hostname)
        self._assert_multiple_equal(
            network_traffic.id, network_traffic_ref,
            f"network-traffic--{attribute['uuid']}"
        )
        self.assertEqual(network_traffic.type, 'network-traffic')
        self.assertEqual(network_traffic.dst_port, int(port))

    def _check_ip_indicator_attribute(self, attribute, indicator):
        feature = attribute['type'].split('-')[1]
        type_pattern = f"network-traffic:{feature}_ref.type = 'ipv4-addr'"
        value_pattern = f"network-traffic:{feature}_ref.value = '{attribute['value']}'"
        self.assertEqual(indicator.pattern, f"[{type_pattern} AND {value_pattern}]")

    def _check_ip_observable_attribute(self, attribute, grouping_ref, observed_data, observable):
        network_id, address_id = grouping_ref
        network, address = observable
        network_ref, address_ref = observed_data['object_refs']
        self._assert_multiple_equal(
            network.id,
            network_id,
            network_ref,
            f"network-traffic--{attribute['uuid']}"
        )
        self.assertEqual(network.type, 'network-traffic')
        feature = attribute['type'].split('-')[1]
        self._assert_multiple_equal(
            address.id,
            address_id,
            address_ref,
            getattr(network, f"{feature}_ref"),
            f"ipv4-addr--{attribute['uuid']}"
        )
        self.assertEqual(address.type, 'ipv4-addr')
        self.assertEqual(address.value, attribute['value'])

    def _check_ip_port_indicator_attribute(self, attribute, indicator):
        feature = attribute['type'].split('|')[0].split('-')[1]
        ip_value, port_value = attribute['value'].split('|')
        type_pattern = f"network-traffic:{feature}_ref.type = 'ipv4-addr'"
        value_pattern = f"network-traffic:{feature}_ref.value = '{ip_value}'"
        port_pattern = f"network-traffic:{feature}_port = '{port_value}'"
        self.assertEqual(indicator.pattern, f"[{type_pattern} AND {value_pattern} AND {port_pattern}]")

    def _check_ip_port_observable_attribute(
            self, attribute, grouping_ref, observed_data, observable):
        network_id, address_id = grouping_ref
        network, address = observable
        network_ref, address_ref = observed_data['object_refs']
        ip_value, port_value = attribute['value'].split('|')
        feature = attribute['type'].split('|')[0].split('-')[1]
        self._assert_multiple_equal(
            network.id, network_id, network_ref,
            f"network-traffic--{attribute['uuid']}"
        )
        self.assertEqual(network.type, 'network-traffic')
        self.assertEqual(getattr(network, f"{feature}_port"), int(port_value))
        self._assert_multiple_equal(
            address.id, address_id, address_ref,
            getattr(network, f"{feature}_ref"),
            f"ipv4-addr--{attribute['uuid']}"
        )
        self.assertEqual(address.type, 'ipv4-addr')
        self.assertEqual(address.value, ip_value)

    def _check_mac_address_observable_attribute(self, attribute, mac_address, object_ref):
        self._assert_multiple_equal(
            mac_address.id, object_ref, f"mac-addr--{attribute['uuid']}"
        )
        self.assertEqual(mac_address.type, 'mac-addr')
        self.assertEqual(mac_address.value, attribute['value'].lower())

    def _check_malware_sample_observable_attribute(self, attribute, observables, object_refs):
        file_object, artifact_object = observables
        file_ref, artifact_ref = object_refs
        filename, hash_value = attribute['value'].split('|')
        self._assert_multiple_equal(
            file_object.id, file_ref, f"file--{attribute['uuid']}"
        )
        self.assertEqual(file_object.type, 'file')
        self.assertEqual(file_object.name, filename)
        self.assertEqual(file_object.hashes['MD5'], hash_value)
        self._assert_multiple_equal(
            artifact_object.id, artifact_ref, file_object.content_ref,
            f"artifact--{attribute['uuid']}"
        )
        self.assertEqual(artifact_object.type, 'artifact')
        data = attribute['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(artifact_object.payload_bin, data)

    def _check_mutex_observable_attribute(self, attribute, mutex, object_ref):
        self._assert_multiple_equal(
            mutex.id, object_ref, f"mutex--{attribute['uuid']}"
        )
        self.assertEqual(mutex.type, 'mutex')
        self.assertEqual(mutex.name, attribute['value'])

    def _check_patterning_language_attribute(self, attribute, indicator, object_ref, identity_id):
        self._check_attribute_indicator_features(indicator, attribute, identity_id, object_ref)
        self.assertEqual(indicator.pattern_type, attribute['type'])
        self.assertEqual(indicator.pattern, f"[{attribute['value']}]")

    def _check_regkey_observable_attribute(self, attribute, registry_key, object_ref):
        self._assert_multiple_equal(
            registry_key.id, object_ref,
            f"windows-registry-key--{attribute['uuid']}"
        )
        self.assertEqual(registry_key.type, 'windows-registry-key')
        self.assertEqual(registry_key.key, attribute['value'].strip())

    def _check_regkey_value_observable_attribute(self, attribute, registry_key, object_ref):
        key, value = attribute['value'].split('|')
        self._assert_multiple_equal(
            registry_key.id, object_ref,
            f"windows-registry-key--{attribute['uuid']}"
        )
        self.assertEqual(registry_key.type, 'windows-registry-key')
        self.assertEqual(registry_key.key, key.strip())
        self.assertEqual(registry_key['values'][0].data, value.strip())

    def _check_url_observable_attribute(self, grouping_ref, observed_data, observable, attribute):
        self._assert_multiple_equal(
            observable.id,
            grouping_ref,
            observed_data.object_refs[0],
            f"url--{attribute['uuid']}"
        )
        self.assertEqual(observable.type, 'url')
        self.assertEqual(observable.value, attribute['value'])

    def _check_x509_fingerprint_observable_attribute(self, grouping_ref, observed_data, observable, attribute):
        self._assert_multiple_equal(
            observable.id,
            grouping_ref,
            observed_data['object_refs'][0],
            f"x509-certificate--{attribute['uuid']}"
        )
        self.assertEqual(observable.type, 'x509-certificate')
        hash_type = self.hash_types_mapping(attribute['type'].split('-')[-1])
        self.assertEqual(observable.hashes[hash_type], attribute['value'])

    @staticmethod
    def _group_list_elements(list_to_group, index):
        grouped_list = []
        tmp = []
        for count, stix_id in enumerate(list_to_group):
            if count % index != 0:
                tmp.append(stix_id)
            else:
                if tmp:
                    grouped_list.append(tmp)
                    tmp = []
        grouped_list.append(tmp)
        return grouped_list

    def _run_indicator_tests(self, event, indicator_only=False):
        self._add_attribute_ids_flag(event)
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        attribute = self.parser._misp_event.attributes[0]
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        if indicator_only:
            identity, grouping, indicator = stix_objects
            identity_id = self._check_identity_features(identity, orgc, timestamp)
            object_ref = self._check_grouping_features(grouping, identity_id)[0]
            self._check_attribute_indicator_features(indicator, attribute, identity_id, object_ref)
            self._check_pattern_features(indicator)
            return attribute['value'], indicator.pattern
        identity, grouping, observed_data, *observables, indicator, relationship = stix_objects
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        od_ref, *observable_refs, indicator_ref, relationship_ref = object_refs
        self._check_attribute_observable_features(observed_data, attribute, identity_id, od_ref)
        self.assertEqual(observable_refs, observed_data.object_refs)
        self._check_attribute_indicator_features(indicator, attribute, identity_id, indicator_ref)
        self._check_pattern_features(indicator)
        self.assertEqual(relationship.id, relationship_ref)
        self.assertEqual(relationship.relationship_type, 'based-on')
        self.assertEqual(relationship.source_ref, indicator_ref)
        self.assertEqual(relationship.target_ref, od_ref)
        return attribute, observables, observable_refs, indicator.pattern

    def _run_indicators_tests(self, event, indicator_only=False):
        self._add_attribute_ids_flag(event)
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        attributes = self.parser._misp_event.attributes
        n_attributes = len(attributes)
        self.assertTrue(n_attributes > 0)
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, *SDOs = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        if indicator_only:
            for attribute, indicator, object_ref in zip(attributes, SDOs, object_refs):
                self._check_attribute_indicator_features(
                    indicator, attribute, identity_id, object_ref
                )
            return attributes, SDOs
        relationships = SDOs[-n_attributes:]
        brol = SDOs[:-n_attributes]
        object_chunks = []
        ref_chunks = []
        indicator_indexes = (i for i, obj in enumerate(brol) if obj['type'] == 'indicator')
        index = 0
        for indicator_index in indicator_indexes:
            object_chunks.append(brol[index:indicator_index + 1])
            ref_chunks.append(object_refs[index:indicator_index + 1])
            index = indicator_index + 1
        for attribute, chunk, object_ref, relationship in zip(attributes, object_chunks, ref_chunks, relationships):
            observed_data, *_, indicator = chunk
            od_ref, *_, indicator_ref = object_ref
            self._check_attribute_indicator_features(indicator, attribute, identity_id, indicator_ref)
            self._check_pattern_features(indicator)
            self._check_attribute_observable_features(observed_data, attribute, identity_id, od_ref)
            self.assertEqual(relationship.relationship_type, 'based-on')
            self.assertEqual(relationship.source_ref, indicator_ref)
            self.assertEqual(relationship.target_ref, od_ref)
        return attributes, object_chunks, ref_chunks, relationships

    def _run_observable_tests(self, event):
        self._remove_attribute_ids_flag(event)
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        attribute = self.parser._misp_event.attributes[0]
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, observed_data, *observable = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        observed_data_id, *observable_refs = self._check_grouping_features(
            grouping, identity_id
        )
        self._check_attribute_observable_features(
            observed_data, attribute, identity_id, observed_data_id
        )
        self.assertEqual(observable_refs, observed_data.object_refs)
        return attribute, observable, observable_refs

    def _run_observables_tests(self, event, index=2):
        self._remove_attribute_ids_flag(event)
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        attributes = self.parser._misp_event.attributes
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, *observables = stix_objects
        observed_datas = observables[::index]
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        ids = self._check_grouping_features(grouping, identity_id)
        observable_ids = ids[::index]
        for attribute, observed_data, observable_id in zip(attributes, observed_datas, observable_ids):
            self._check_attribute_observable_features(
                observed_data, attribute, identity_id, observable_id
            )
        if index == 2:
            return (
                attributes,
                [value for count, value in enumerate(ids) if count % index != 0],
                observed_datas,
                [value for count, value in enumerate(observables) if count % index != 0]
            )
        return (
            attributes,
            self._group_list_elements(ids, index),
            observed_datas,
            self._group_list_elements(observables, index)
        )

    def _test_embedded_indicator_attribute_galaxy(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        attribute = self.parser._misp_event.attributes[0]
        event_galaxy = self.parser._misp_event.galaxies[0]
        stix_objects = self._check_bundle_features(13)
        self._check_spec_versions(stix_objects)
        (identity, grouping, attack_pattern, course_of_action, custom,
         observed_data, domain, indicator, malware, *relationships) = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        (ap_ref, coa_ref, custom_ref, od_ref, domain_ref, indicator_ref,
         malware_ref, *relationship_refs) = object_refs
        ap_galaxy, coa_galaxy, custom_galaxy = attribute['Galaxy']
        self._assert_multiple_equal(
            attack_pattern.id, ap_ref,
            f"attack-pattern--{ap_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self._assert_multiple_equal(
            course_of_action.id, coa_ref,
            f"course-of-action--{coa_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self._assert_multiple_equal(
            custom.id, custom_ref,
            f"misp-galaxy-cluster--{custom_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self._assert_multiple_equal(
            observed_data.id, od_ref, f"observed-data--{attribute['uuid']}"
        )
        self._assert_multiple_equal(
            domain.id, domain_ref, f"domain-name--{attribute['uuid']}"
        )
        self._assert_multiple_equal(
            indicator.id, indicator_ref, f"indicator--{attribute['uuid']}"
        )
        self._assert_multiple_equal(
            malware.id, malware_ref,
            f"malware--{event_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        for relationship, relationship_ref in zip(relationships, relationship_refs):
            self.assertEqual(relationship.id, relationship_ref)
        timestamp = attribute['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(attribute['timestamp'])
        od_ap_rel, od_coa_rel, od_custom_rel, ind_od_rel = relationships
        self._check_relationship_features(
            od_ap_rel, od_ref, ap_ref, 'related-to', timestamp,
        )
        self._check_relationship_features(
            od_coa_rel, od_ref, coa_ref, 'related-to', timestamp
        )
        self._check_relationship_features(
            od_custom_rel, od_ref, custom_ref, 'related-to', timestamp
        )
        self._check_relationship_features(
            ind_od_rel, indicator_ref, od_ref, 'based-on', timestamp
        )

    def _test_embedded_non_indicator_attribute_galaxy(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        attribute = self.parser._misp_event.attributes[0]
        event_coa_galaxy, malware_galaxy = self.parser._misp_event.galaxies
        stix_objects = self._check_bundle_features(8)
        self._check_spec_versions(stix_objects)
        identity, grouping, attack_pattern, course_of_action, vulnerability, malware, *relationships = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        ap_ref, coa_ref, vulnerability_ref, malware_ref, apr_ref, coar_ref = object_refs
        ap_relationship, coa_relationship = relationships
        ap_galaxy, coa_galaxy = attribute['Galaxy']
        self._assert_multiple_equal(
            attack_pattern.id,
            ap_ref,
            f"attack-pattern--{ap_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self._assert_multiple_equal(
            course_of_action.id,
            coa_ref,
            f"course-of-action--{event_coa_galaxy['GalaxyCluster'][0]['uuid']}",
            f"course-of-action--{coa_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self._assert_multiple_equal(
            vulnerability.id,
            vulnerability_ref,
            f"vulnerability--{attribute['uuid']}"
        )
        self._assert_multiple_equal(
            malware.id,
            malware_ref,
            f"malware--{malware_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self.assertEqual(ap_relationship.id, apr_ref)
        self.assertEqual(coa_relationship.id, coar_ref)
        timestamp = attribute['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self._check_relationship_features(ap_relationship, vulnerability_ref, ap_ref, 'related-to', timestamp)
        self._check_relationship_features(coa_relationship, vulnerability_ref, coa_ref, 'related-to', timestamp)

    def _test_embedded_observable_attribute_galaxy(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        attribute = self.parser._misp_event.attributes[0]
        event_galaxy = self.parser._misp_event.galaxies[0]
        stix_objects = self._check_bundle_features(7)
        self._check_spec_versions(stix_objects)
        identity, grouping, attack_pattern, observed_data, autonomous_system, malware, relationship = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        ap_ref, od_ref, as_ref, malware_ref, relationship_ref = object_refs
        self._assert_multiple_equal(
            attack_pattern.id,
            ap_ref,
            f"attack-pattern--{attribute['Galaxy'][0]['GalaxyCluster'][0]['uuid']}"
        )
        self._assert_multiple_equal(
            observed_data.id,
            od_ref,
            f"observed-data--{attribute['uuid']}"
        )
        self._assert_multiple_equal(
            autonomous_system.id,
            as_ref,
            f"autonomous-system--{attribute['uuid']}"
        )
        self._assert_multiple_equal(
            malware.id,
            malware_ref,
            f"malware--{event_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self.assertEqual(relationship.id, relationship_ref)
        timestamp = attribute['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self._check_relationship_features(
            relationship, od_ref, ap_ref, 'related-to', timestamp
        )

    def _test_event_with_as_indicator_attribute(self, event):
        attribute, observable, object_refs, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observable), len(object_refs), 1)
        self._check_as_observable_attribute(attribute, observable[0], object_refs[0])
        self.assertEqual(pattern, f"[autonomous-system:number = '{attribute.value}']")

    def _test_event_with_as_observable_attribute(self, event):
        attribute, observable, object_refs = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observable), len(object_refs), 1)
        self._check_as_observable_attribute(attribute, observable[0], object_refs[0])

    def _test_event_with_attachment_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._check_attachment_observable_attribute(attribute, observables, object_refs)
        file_pattern = f"file:name = '{attribute['value']}'"
        data = attribute['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        data_pattern = f"file:content_ref.payload_bin = '{data}'"
        self.assertEqual(pattern, f"[{file_pattern} AND {data_pattern}]")

    def _test_event_with_attachment_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._check_attachment_observable_attribute(attribute, observables, object_refs)

    def _test_event_with_campaign_name_attribute(self, event):
        self._remove_attribute_ids_flag(event)
        orgc = event['Orgc']
        attribute = event['Attribute'][0]
        self.parser.parse_misp_event(event)
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, campaign = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_ref = self._check_grouping_features(grouping, identity_id)[0]
        self._check_attribute_campaign_features(
            campaign,
            attribute,
            identity_id,
            object_ref
        )
        self.assertEqual(campaign.name, attribute['value'])

    def _test_event_with_custom_attributes(self, event):
        orgc = event['Orgc']
        attributes = event['Attribute']
        self.parser.parse_misp_event(event)
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, *custom_objects = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        for attribute, custom_object, object_ref in zip(attributes, custom_objects, object_refs):
            self._run_custom_attribute_tests(attribute, custom_object, object_ref, identity_id)

    def _test_event_with_malware_sample_attribute_with_invalid_md5(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        attribute = self.parser._misp_event.attributes[0]
        identity, grouping, custom_object = self._strip_misp_extensions()
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_ref, = self._check_grouping_features(grouping, identity_id)
        # Carried where the custom properties lost them
        for field in ('data', 'first_seen', 'last_seen'):
            self.assertIn(field, custom_object)
        self.assertIs(custom_object.to_ids, False)
        self._run_custom_attribute_tests(
            attribute, custom_object, object_ref, identity_id
        )

    def _test_event_with_domain_indicator_attribute(self, event):
        attribute, observable, object_refs, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observable), len(object_refs), 1)
        self._check_domain_observable_attribute(attribute, observable[0], object_refs[0])
        self.assertEqual(pattern, f"[domain-name:value = '{attribute['value']}']")

    def _test_event_with_domain_observable_attribute(self, event):
        attribute, observable, object_refs = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observable), len(object_refs), 1)
        self._check_domain_observable_attribute(attribute, observable[0], object_refs[0])

    def _test_event_with_domain_ip_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._check_domain_ip_observable_attribute(attribute, observables, object_refs)
        domain, ip = attribute['value'].split('|')
        domain_pattern = f"domain-name:value = '{domain}'"
        ip_pattern = f"domain-name:resolves_to_refs[*].value = '{ip}'"
        self.assertEqual(pattern, f'[{domain_pattern} AND {ip_pattern}]')

    def _test_event_with_domain_ip_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._check_domain_ip_observable_attribute(attribute, observables, object_refs)

    def _test_event_with_email_attachment_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._check_email_attachment_observable_attribute(attribute, observables, object_refs)
        self.assertEqual(
            pattern,
            f"[email-message:body_multipart[*].body_raw_ref.name = '{attribute['value']}']"
        )

    def _test_event_with_email_attachment_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._check_email_attachment_observable_attribute(attribute, observables, object_refs)

    def _test_event_with_email_body_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_email_body_observable_attribute(attribute, observables[0], object_refs[0])
        self.assertEqual(
            pattern, f"[email-message:body = '{attribute['value']}']"
        )

    def _test_event_with_email_body_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_email_body_observable_attribute(attribute, observables[0], object_refs[0])

    def _test_event_with_email_destination_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._check_email_destination_observable_attribute(attribute, observables, object_refs)
        self.assertEqual(pattern, f"[email-message:to_refs[*].value = '{attribute['value']}']")

    def _test_event_with_email_destination_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._check_email_destination_observable_attribute(attribute, observables, object_refs)

    def _test_event_with_email_header_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_email_header_observable_attribute(attribute, observables[0], object_refs[0])
        self.assertEqual(pattern, f"[email-message:received_lines = '{attribute['value']}']")

    def _test_event_with_email_header_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_email_header_observable_attribute(attribute, observables[0], object_refs[0])

    def _test_event_with_email_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_email_observable_attribute(attribute, observables[0], object_refs[0])
        self.assertEqual(pattern, f"[email-addr:value = '{attribute['value']}']")

    def _test_event_with_email_message_id_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_email_message_id_observable_attribute(attribute, observables[0], object_refs[0])
        self.assertEqual(pattern, f"[email-message:message_id = '{attribute['value']}']")

    def _test_event_with_email_message_id_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_email_message_id_observable_attribute(attribute, observables[0], object_refs[0])

    def _test_event_with_email_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_email_observable_attribute(attribute, observables[0], object_refs[0])

    def _test_event_with_email_reply_to_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_email_reply_to_observable_attribute(attribute, observables[0], object_refs[0])
        self.assertEqual(
            pattern,
            f"[email-message:additional_header_fields.reply_to = '{attribute['value']}']"
        )

    def _test_event_with_email_reply_to_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_email_reply_to_observable_attribute(attribute, observables[0], object_refs[0])

    def _test_event_with_email_source_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._check_email_source_observable_attribute(attribute, observables, object_refs)
        self.assertEqual(pattern, f"[email-message:from_ref.value = '{attribute['value']}']")

    def _test_event_with_email_source_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._check_email_source_observable_attribute(attribute, observables, object_refs)

    def _test_event_with_email_subject_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_email_subject_observable_attribute(attribute, observables[0], object_refs[0])
        self.assertEqual(pattern, f"[email-message:subject = '{attribute['value']}']")

    def _test_event_with_email_subject_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_email_subject_observable_attribute(attribute, observables[0], object_refs[0])

    def _test_event_with_email_x_mailer_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_email_x_mailer_observable_attribute(attribute, observables[0], object_refs[0])
        self.assertEqual(
            pattern,
            f"[email-message:additional_header_fields.x_mailer = '{attribute['value']}']"
        )

    def _test_event_with_email_x_mailer_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_email_x_mailer_observable_attribute(attribute, observables[0], object_refs[0])

    def _test_event_with_filename_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_filename_observable_attribute(attribute, observables[0], object_refs[0])
        self.assertEqual(pattern, f"[file:name = '{attribute['value']}']")

    def _test_event_with_filename_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_filename_observable_attribute(attribute, observables[0], object_refs[0])

    def _test_event_with_github_username_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_github_username_observable_attribute(attribute, observables[0], object_refs[0])
        self.assertEqual(
            pattern,
            f"[user-account:account_type = 'github' AND user-account:account_login = '{attribute['value']}']"
        )

    def _test_event_with_github_username_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_github_username_observable_attribute(attribute, observables[0], object_refs[0])

    def _test_event_with_hostname_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_hostname_observable_attribute(attribute, observables[0], object_refs[0])
        self.assertEqual(pattern, f"[domain-name:value = '{attribute['value']}']")

    def _test_event_with_hostname_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_hostname_observable_attribute(attribute, observables[0], object_refs[0])

    def _test_event_with_hostname_port_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._check_hostname_port_observable_attribute(attribute, observables, object_refs)
        hostname, port = attribute['value'].split('|')
        hostname_pattern = f"domain-name:value = '{hostname}'"
        port_pattern = f"network-traffic:dst_port = '{port}'"
        self.assertEqual(pattern, f"[{hostname_pattern} AND {port_pattern}]")

    def _test_event_with_hostname_port_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._check_hostname_port_observable_attribute(attribute, observables, object_refs)

    def _test_event_with_mac_address_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_mac_address_observable_attribute(attribute, observables[0], object_refs[0])
        self.assertEqual(pattern, f"[mac-addr:value = '{attribute['value']}']")

    def _test_event_with_mac_address_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_mac_address_observable_attribute(attribute, observables[0], object_refs[0])

    def _test_event_with_malware_sample_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._check_malware_sample_observable_attribute(attribute, observables, object_refs)
        data = attribute['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        filename, hash_value = attribute['value'].split('|')
        data_pattern, file_pattern, hash_pattern, mime_type, encryption, decryption = pattern[1:-1].split(' AND ')
        self.assertEqual(data_pattern, f"file:content_ref.payload_bin = '{data}'")
        self.assertEqual(file_pattern, f"file:name = '{filename}'")
        self.assertEqual(hash_pattern, f"file:hashes.MD5 = '{hash_value}'")
        self.assertEqual(mime_type, f"file:content_ref.mime_type = 'application/zip'")
        self.assertEqual(encryption, f"file:content_ref.encryption_algorithm = 'mime-type-indicated'")
        self.assertEqual(decryption, f"file:content_ref.decryption_key = 'infected'")

    def _test_event_with_malware_sample_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._check_malware_sample_observable_attribute(attribute, observables, object_refs)

    def _test_event_with_mutex_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_mutex_observable_attribute(attribute, observables[0], object_refs[0])
        self.assertEqual(pattern, f"[mutex:name = '{attribute['value']}']")

    def _test_event_with_mutex_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_mutex_observable_attribute(attribute, observables[0], object_refs[0])

    def _test_event_with_port_indicator_attribute(self, event):
        attribute_value, pattern = self._run_indicator_tests(event, indicator_only=True)
        self.assertEqual(pattern, f"[network-traffic:dst_port = '{attribute_value}']")

    def _test_event_with_regkey_indicator_attribute(self, event):
        attribute, observables, object_ref, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observables), len(object_ref), 1)
        self._check_regkey_observable_attribute(attribute, observables[0], object_ref[0])
        self.assertEqual(
            pattern.replace('\\\\', '\\'),
            f"[windows-registry-key:key = '{attribute['value'].strip()}']"
        )

    def _test_event_with_regkey_observable_attribute(self, event):
        attribute, observables, object_ref = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observables), len(object_ref), 1)
        self._check_regkey_observable_attribute(attribute, observables[0], object_ref[0])

    def _test_event_with_regkey_value_indicator_attribute(self, event):
        attribute, observables, object_refs, pattern = self._run_indicator_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_regkey_value_observable_attribute(attribute, observables[0], object_refs[0])
        key, value = attribute['value'].split('|')
        key_pattern = f"windows-registry-key:key = '{self._sanitise_registry_key_value(key)}'"
        value_pattern = f"windows-registry-key:values.data = '{self._sanitise_registry_key_value(value)}'"
        self.assertEqual(pattern, f"[{key_pattern} AND {value_pattern}]")

    def _test_event_with_regkey_value_observable_attribute(self, event):
        attribute, observables, object_refs = self._run_observable_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_regkey_value_observable_attribute(attribute, observables[0], object_refs[0])

    def _test_event_with_regkey_value_attribute_no_separator(self, event):
        attribute_value, pattern = self._run_indicator_tests(event, indicator_only=True)
        self.assertEqual(
            pattern.replace('\\\\', '\\'),
            f"[windows-registry-key:key = '{attribute_value}']"
        )
        self.assertEqual(
            self.parser.warnings[event['uuid']],
            [
                'The regkey|value MISP Attribute should have a composite '
                f'value: {attribute_value}.'
            ]
        )

    def _test_event_with_size_in_bytes_indicator_attribute(self, event):
        attribute_value, pattern = self._run_indicator_tests(event, indicator_only=True)
        self.assertEqual(pattern, f"[file:size = '{attribute_value}']")

    def _test_event_with_vulnerability_attribute(self, event):
        self._add_attribute_ids_flag(event)
        orgc = event['Orgc']
        attribute = event['Attribute'][0]
        self.parser.parse_misp_event(event)
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, vulnerability = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_ref = self._check_grouping_features(grouping, identity_id)[0]
        self._check_attribute_vulnerability_features(
            vulnerability, attribute, identity_id, object_ref
        )
        self.assertEqual(vulnerability.name, attribute['value'])
        self._check_external_reference(
            vulnerability.external_references[0], 'cve', attribute['value']
        )


class TestSTIX21JSONAttributesExport(TestSTIX21AttributesExport):
    @classmethod
    def tearDownClass(self):
        attributes_documentation = AttributesDocumentationUpdater(
            'misp_attributes_to_stix21',
            self._attributes_v21,
            'export'
        )
        attributes_documentation.check_export_mapping()
        custom_attributes_documentation = AttributesDocumentationUpdater(
            'misp_custom_attributes_to_stix21',
            self._custom_attributes_v21,
            'export'
        )
        custom_attributes_documentation.check_export_mapping()

    def test_embedded_indicator_attribute_galaxy(self):
        event = get_embedded_indicator_attribute_galaxy()
        self._test_embedded_indicator_attribute_galaxy(event['Event'])

    def test_embedded_non_indicator_attribute_galaxy(self):
        event = get_embedded_non_indicator_attribute_galaxy()
        self._test_embedded_non_indicator_attribute_galaxy(event['Event'])

    def test_embedded_observable_attribute_galaxy(self):
        event = get_embedded_observable_attribute_galaxy()
        self._test_embedded_observable_attribute_galaxy(event['Event'])

    def test_event_with_as_indicator_attribute(self):
        event = get_event_with_as_attribute()
        self._test_event_with_as_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_as_observable_attribute(self):
        event = get_event_with_as_attribute()
        self._test_event_with_as_observable_attribute(event['Event'])

    def test_event_with_attachment_indicator_attribute(self):
        event = get_event_with_attachment_attribute()
        self._test_event_with_attachment_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_attachment_observable_attribute(self):
        event = get_event_with_attachment_attribute()
        self._test_event_with_attachment_observable_attribute(event['Event'])

    def test_event_with_campaign_name_attribute(self):
        event = get_event_with_campaign_name_attribute()
        self._test_event_with_campaign_name_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_attributes(self):
        event = get_event_with_stix2_custom_attributes()
        self._test_event_with_custom_attributes(event['Event'])
        for attribute, custom_attribute in zip(
                self.parser._misp_event.attributes,
                self.parser.stix_objects[2:]):
            self._populate_custom_attributes_documentation(
                attribute, custom_attribute
            )

    def test_event_with_malware_sample_attribute_with_invalid_md5(self):
        event = get_event_with_malware_sample_attribute_with_invalid_md5()
        self._test_event_with_malware_sample_attribute_with_invalid_md5(
            event['Event']
        )

    def test_event_with_domain_indicator_attribute(self):
        event = get_event_with_domain_attribute()
        self._test_event_with_domain_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_domain_observable_attribute(self):
        event = get_event_with_domain_attribute()
        self._test_event_with_domain_observable_attribute(event['Event'])

    def test_event_with_domain_ip_indicator_attribute(self):
        event = get_event_with_domain_ip_attribute()
        self._test_event_with_domain_ip_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_domain_ip_observable_attribute(self):
        event = get_event_with_domain_ip_attribute()
        self._test_event_with_domain_ip_observable_attribute(event['Event'])

    def test_event_with_email_attachment_indicator_attribute(self):
        event = get_event_with_email_attachment_attribute()
        self._test_event_with_email_attachment_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_email_attachment_observable_attribute(self):
        event = get_event_with_email_attachment_attribute()
        self._test_event_with_email_attachment_observable_attribute(event['Event'])

    def test_event_with_email_body_indicator_attribute(self):
        event = get_event_with_email_body_attribute()
        self._test_event_with_email_body_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_email_body_observable_attribute(self):
        event = get_event_with_email_body_attribute()
        self._test_event_with_email_body_observable_attribute(event['Event'])

    def test_event_with_email_destination_indicator_attribute(self):
        event = get_event_with_email_destination_attribute()
        self._test_event_with_email_destination_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_email_destination_observable_attribute(self):
        event = get_event_with_email_destination_attribute()
        self._test_event_with_email_destination_observable_attribute(event['Event'])

    def test_event_with_email_header_indicator_attribute(self):
        event = get_event_with_email_header_attribute()
        self._test_event_with_email_header_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_email_header_observable_attribute(self):
        event = get_event_with_email_header_attribute()
        self._test_event_with_email_header_observable_attribute(event['Event'])

    def test_event_with_email_indicator_attribute(self):
        event = get_event_with_email_address_attribute()
        self._test_event_with_email_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_email_message_id_indicator_attribute(self):
        event = get_event_with_email_message_id_attribute()
        self._test_event_with_email_message_id_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_email_message_id_observable_attribute(self):
        event = get_event_with_email_message_id_attribute()
        self._test_event_with_email_message_id_observable_attribute(event['Event'])

    def test_event_with_email_observable_attribute(self):
        event = get_event_with_email_address_attribute()
        self._test_event_with_email_observable_attribute(event['Event'])

    def test_event_with_email_reply_to_indicator_attribute(self):
        event = get_event_with_email_reply_to_attribute()
        self._test_event_with_email_reply_to_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_email_reply_to_observable_attribute(self):
        event = get_event_with_email_reply_to_attribute()
        self._test_event_with_email_reply_to_observable_attribute(event['Event'])

    def test_event_with_email_source_indicator_attribute(self):
        event = get_event_with_email_source_attribute()
        self._test_event_with_email_source_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_email_source_observable_attribute(self):
        event = get_event_with_email_source_attribute()
        self._test_event_with_email_source_observable_attribute(event['Event'])

    def test_event_with_email_subject_indicator_attribute(self):
        event = get_event_with_email_subject_attribute()
        self._test_event_with_email_subject_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_email_subject_observable_attribute(self):
        event = get_event_with_email_subject_attribute()
        self._test_event_with_email_subject_observable_attribute(event['Event'])

    def test_event_with_email_x_mailer_indicator_attribute(self):
        event = get_event_with_email_x_mailer_attribute()
        self._test_event_with_email_x_mailer_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_email_x_mailer_observable_attribute(self):
        event = get_event_with_email_x_mailer_attribute()
        self._test_event_with_email_x_mailer_observable_attribute(event['Event'])

    def test_event_with_filename_indicator_attribute(self):
        event = get_event_with_filename_attribute()
        self._test_event_with_filename_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_filename_observable_attribute(self):
        event = get_event_with_filename_attribute()
        self._test_event_with_filename_observable_attribute(event['Event'])

    def test_event_with_github_username_indicator_attribute(self):
        event = get_event_with_github_username_attribute()
        self._test_event_with_github_username_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_github_username_observable_attribute(self):
        event = get_event_with_github_username_attribute()
        self._test_event_with_github_username_observable_attribute(event['Event'])

    def test_event_with_hash_composite_indicator_attributes(self):
        event = get_event_with_hash_composite_attributes()
        stix_objects = self._run_indicators_tests(event['Event'])
        for attribute, objects, object_refs, relationship in zip(*stix_objects):
            observed_data, observable, indicator = objects
            _, observable_ref, _ = object_refs
            self._check_hash_composite_indicator_attribute(attribute, indicator)
            self._check_hash_composite_observable_attribute(
                observable_ref, observed_data, observable, attribute
            )
            self._populate_documentation(
                attribute=attribute, stix=[*objects, relationship]
            )

    def test_event_with_hash_composite_observable_attributes(self):
        event = get_event_with_hash_composite_attributes()
        attributes, grouping_refs, observed_datas, observables = self._run_observables_tests(event['Event'])
        for grouping_ref, observed_data, observable, attribute in zip(grouping_refs, observed_datas, observables, attributes):
            self._check_hash_composite_observable_attribute(grouping_ref, observed_data, observable, attribute)

    def test_event_with_hash_indicator_attributes(self):
        event = get_event_with_hash_attributes()
        stix_objects = self._run_indicators_tests(event['Event'])
        for attribute, objects, object_refs, relationship in zip(*stix_objects):
            observed_data, observable, indicator = objects
            _, observable_ref, _ = object_refs
            self._check_hash_indicator_attribute(attribute, indicator)
            self._check_hash_observable_attribute(
                observable_ref, observed_data, observable, attribute
            )
            self._populate_documentation(
                attribute=attribute, stix=[*objects, relationship]
            )

    def test_event_with_hash_observable_attributes(self):
        event = get_event_with_hash_attributes()
        attributes, grouping_refs, observed_datas, observables = self._run_observables_tests(event['Event'])
        for grouping_ref, observed_data, observable, attribute in zip(grouping_refs, observed_datas, observables, attributes):
            self._check_hash_observable_attribute(grouping_ref, observed_data, observable, attribute)

    def test_event_with_hostname_indicator_attribute(self):
        event = get_event_with_hostname_attribute()
        self._test_event_with_hostname_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_hostname_observable_attribute(self):
        event = get_event_with_hostname_attribute()
        self._test_event_with_hostname_observable_attribute(event['Event'])

    def test_event_with_hostname_port_indicator_attribute(self):
        event = get_event_with_hostname_port_attribute()
        self._test_event_with_hostname_port_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_hostname_port_observable_attribute(self):
        event = get_event_with_hostname_port_attribute()
        self._test_event_with_hostname_port_observable_attribute(event['Event'])

    def test_event_with_http_indicator_attributes(self):
        event = get_event_with_http_attributes()
        attributes, indicators = self._run_indicators_tests(event['Event'], indicator_only=True)
        for attribute, indicator, feature in zip(attributes, indicators, self._http_features):
            self.assertEqual(
                indicator.pattern,
                f"[{self._http_prefix}.{feature} = '{attribute['value']}']"
            )
            self._populate_documentation(attribute=attribute, stix=indicator)

    def test_event_with_ip_indicator_attributes(self):
        event = get_event_with_ip_attributes()
        stix_objects = self._run_indicators_tests(event['Event'])
        for attribute, objects, object_refs, relationship in zip(*stix_objects):
            observed_data, *observables, indicator = objects
            _, *observable_refs, _ = object_refs
            self._check_ip_indicator_attribute(attribute, indicator)
            self._check_ip_observable_attribute(
                attribute, observable_refs, observed_data, observables
            )
            self._populate_documentation(
                attribute=attribute, stix=[*objects, relationship]
            )

    def test_event_with_ip_observable_attributes(self):
        event = get_event_with_ip_attributes()
        attributes, grouping_refs, observed_datas, observables = self._run_observables_tests(event['Event'], index=3)
        for attribute, grouping_ref, observed_data, observable in zip(attributes, grouping_refs, observed_datas, observables):
            self._check_ip_observable_attribute(attribute, grouping_ref, observed_data, observable)

    def test_event_with_ip_port_indicator_attributes(self):
        event = get_event_with_ip_port_attributes()
        stix_objects = self._run_indicators_tests(event['Event'])
        for attribute, objects, object_refs, relationship in zip(*stix_objects):
            observed_data, *observables, indicator = objects
            _, *observable_refs, _ = object_refs
            self._check_ip_port_indicator_attribute(attribute, indicator)
            self._check_ip_port_observable_attribute(
                attribute, observable_refs, observed_data, observables
            )
            self._populate_documentation(
                attribute=attribute, stix=[*objects, relationship]
            )

    def test_event_with_ip_port_observable_attributes(self):
        event = get_event_with_ip_port_attributes()
        attributes, grouping_refs, observed_datas, observables = self._run_observables_tests(event['Event'], index=3)
        for attribute, grouping_ref, observed_data, observable in zip(attributes, grouping_refs, observed_datas, observables):
            self._check_ip_port_observable_attribute(attribute, grouping_ref, observed_data, observable)

    def test_event_with_mac_address_indicator_attribute(self):
        event = get_event_with_mac_address_attribute()
        self._test_event_with_mac_address_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_mac_address_observable_attribute(self):
        event = get_event_with_mac_address_attribute()
        self._test_event_with_mac_address_observable_attribute(event['Event'])

    def test_event_with_malware_sample_indicator_attribute(self):
        event = get_event_with_malware_sample_attribute()
        self._test_event_with_malware_sample_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_malware_sample_observable_attribute(self):
        event = get_event_with_malware_sample_attribute()
        self._test_event_with_malware_sample_observable_attribute(event['Event'])

    def test_event_with_mutex_indicator_attribute(self):
        event = get_event_with_mutex_attribute()
        self._test_event_with_mutex_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_mutex_observable_attribute(self):
        event = get_event_with_mutex_attribute()
        self._test_event_with_mutex_observable_attribute(event['Event'])

    def test_event_with_patterning_language_attributes(self):
        event = get_event_with_patterning_language_attributes()
        orgc = event['Event']['Orgc']
        self.parser.parse_misp_event(event)
        attributes = self.parser._misp_event.attributes
        timestamp = self.parser._misp_event.timestamp
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, *indicators = stix_objects
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        for attribute, indicator, object_ref in zip(attributes, indicators, object_refs):
            self._check_patterning_language_attribute(attribute, indicator, object_ref, identity_id)
            self._populate_documentation(attribute=attribute, stix=indicator)

    def test_event_with_port_indicator_attribute(self):
        event = get_event_with_port_attribute()
        self._test_event_with_port_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_regkey_indicator_attribute(self):
        event = get_event_with_regkey_attribute()
        self._test_event_with_regkey_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_regkey_observable_attribute(self):
        event = get_event_with_regkey_attribute()
        self._test_event_with_regkey_observable_attribute(event['Event'])

    def test_event_with_regkey_value_indicator_attribute(self):
        event = get_event_with_regkey_value_attribute()
        self._test_event_with_regkey_value_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_regkey_value_observable_attribute(self):
        event = get_event_with_regkey_value_attribute()
        self._test_event_with_regkey_value_observable_attribute(event['Event'])

    def test_event_with_regkey_value_attribute_no_separator(self):
        event = get_event_with_regkey_value_attribute_no_separator()
        self._test_event_with_regkey_value_attribute_no_separator(event['Event'])

    def test_event_with_size_in_bytes_indicator_attribute(self):
        event = get_event_with_size_in_bytes_attribute()
        self._test_event_with_size_in_bytes_indicator_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_url_indicator_attributes(self):
        event = get_event_with_url_attributes()
        stix_objects = self._run_indicators_tests(event['Event'])
        for attribute, objects, object_refs, relationship in zip(*stix_objects):
            observed_data, observable, indicator = objects
            _, observable_ref, _ = object_refs
            self._check_url_observable_attribute(
                observable_ref, observed_data, observable, attribute
            )
            self.assertEqual(indicator.pattern, f"[url:value = '{attribute['value']}']")
            self._populate_documentation(
                attribute=attribute, stix=[*objects, relationship]
            )

    def test_event_with_url_observable_attributes(self):
        event = get_event_with_url_attributes()
        attributes, grouping_refs, observed_datas, observables = self._run_observables_tests(event['Event'])
        for grouping_ref, observed_data, observable, attribute in zip(grouping_refs, observed_datas, observables, attributes):
            self._check_url_observable_attribute(grouping_ref, observed_data, observable, attribute)

    def test_event_with_vulnerability_attribute(self):
        event = get_event_with_vulnerability_attribute()
        self._test_event_with_vulnerability_attribute(event['Event'])
        self._populate_documentation(
            attribute=self.parser._misp_event.attributes[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_x509_fingerprint_indicator_attributes(self):
        event = get_event_with_x509_fingerprint_attributes()
        stix_objects = self._run_indicators_tests(event['Event'])
        for attribute, objects, object_refs, relationship in zip(*stix_objects):
            observed_data, observable, indicator = objects
            _, observable_ref, _ = object_refs
            self._check_x509_fingerprint_observable_attribute(
                observable_ref, observed_data, observable, attribute
            )
            hash_type = self.parser._mapping.hash_pattern_mapping(
                attribute['type'].split('-')[-1].upper()
            )
            self.assertEqual(
                indicator.pattern,
                f"[x509-certificate:hashes.{self.parser._quote_segment(hash_type)} = '{attribute['value']}']"
            )
            self._populate_documentation(
                attribute=attribute, stix=[*objects, relationship]
            )

    def test_event_with_x509_fingerprint_observable_attributes(self):
        event = get_event_with_x509_fingerprint_attributes()
        attributes, grouping_refs, observed_datas, observables = self._run_observables_tests(event['Event'])
        for grouping_ref, observed_data, observable, attribute in zip(grouping_refs, observed_datas, observables, attributes):
            self._check_x509_fingerprint_observable_attribute(grouping_ref, observed_data, observable, attribute)


class TestSTIX21MISPAttributesExport(TestSTIX21AttributesExport):
    def test_embedded_indicator_attribute_galaxy(self):
        event = get_embedded_indicator_attribute_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_embedded_indicator_attribute_galaxy(misp_event)

    def test_embedded_non_indicator_attribute_galaxy(self):
        event = get_embedded_non_indicator_attribute_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_embedded_non_indicator_attribute_galaxy(misp_event)

    def test_embedded_observable_attribute_galaxy(self):
        event = get_embedded_observable_attribute_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_embedded_observable_attribute_galaxy(misp_event)

    def test_event_with_as_indicator_attribute(self):
        event = get_event_with_as_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_as_indicator_attribute(misp_event)

    def test_event_with_as_observable_attribute(self):
        event = get_event_with_as_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_as_observable_attribute(misp_event)

    def test_event_with_attachment_indicator_attribute(self):
        event = get_event_with_attachment_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_attachment_indicator_attribute(misp_event)

    def test_event_with_attachment_observable_attribute(self):
        event = get_event_with_attachment_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_attachment_observable_attribute(misp_event)

    def test_event_with_campaign_name_attribute(self):
        event = get_event_with_campaign_name_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_campaign_name_attribute(misp_event)

    def test_event_with_custom_attributes(self):
        event = get_event_with_stix2_custom_attributes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_custom_attributes(misp_event)

    def test_event_with_malware_sample_attribute_with_invalid_md5(self):
        event = get_event_with_malware_sample_attribute_with_invalid_md5()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_malware_sample_attribute_with_invalid_md5(
            misp_event
        )

    def test_event_with_domain_indicator_attribute(self):
        event = get_event_with_domain_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_domain_indicator_attribute(misp_event)

    def test_event_with_domain_observable_attribute(self):
        event = get_event_with_domain_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_domain_observable_attribute(misp_event)

    def test_event_with_domain_ip_indicator_attribute(self):
        event = get_event_with_domain_ip_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_domain_ip_indicator_attribute(misp_event)

    def test_event_with_domain_ip_observable_attribute(self):
        event = get_event_with_domain_ip_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_domain_ip_observable_attribute(misp_event)

    def test_event_with_email_attachment_indicator_attribute(self):
        event = get_event_with_email_attachment_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_attachment_indicator_attribute(misp_event)

    def test_event_with_email_attachment_observable_attribute(self):
        event = get_event_with_email_attachment_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_attachment_observable_attribute(misp_event)

    def test_event_with_email_body_indicator_attribute(self):
        event = get_event_with_email_body_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_body_indicator_attribute(misp_event)

    def test_event_with_email_body_observable_attribute(self):
        event = get_event_with_email_body_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_body_observable_attribute(misp_event)

    def test_event_with_email_destination_indicator_attribute(self):
        event = get_event_with_email_destination_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_destination_indicator_attribute(misp_event)

    def test_event_with_email_destination_observable_attribute(self):
        event = get_event_with_email_destination_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_destination_observable_attribute(misp_event)

    def test_event_with_email_header_indicator_attribute(self):
        event = get_event_with_email_header_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_header_indicator_attribute(misp_event)

    def test_event_with_email_header_observable_attribute(self):
        event = get_event_with_email_header_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_header_observable_attribute(misp_event)

    def test_event_with_email_indicator_attribute(self):
        event = get_event_with_email_address_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_indicator_attribute(misp_event)

    def test_event_with_email_message_id_indicator_attribute(self):
        event = get_event_with_email_message_id_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_message_id_indicator_attribute(misp_event)

    def test_event_with_email_message_id_observable_attribute(self):
        event = get_event_with_email_message_id_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_message_id_observable_attribute(misp_event)

    def test_event_with_email_observable_attribute(self):
        event = get_event_with_email_address_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_observable_attribute(misp_event)

    def test_event_with_email_reply_to_indicator_attribute(self):
        event = get_event_with_email_reply_to_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_reply_to_indicator_attribute(misp_event)

    def test_event_with_email_reply_to_observable_attribute(self):
        event = get_event_with_email_reply_to_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_reply_to_observable_attribute(misp_event)

    def test_event_with_email_source_indicator_attribute(self):
        event = get_event_with_email_source_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_source_indicator_attribute(misp_event)

    def test_event_with_email_source_observable_attribute(self):
        event = get_event_with_email_source_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_source_observable_attribute(misp_event)

    def test_event_with_email_subject_indicator_attribute(self):
        event = get_event_with_email_subject_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_subject_indicator_attribute(misp_event)

    def test_event_with_email_subject_observable_attribute(self):
        event = get_event_with_email_subject_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_subject_observable_attribute(misp_event)

    def test_event_with_email_x_mailer_indicator_attribute(self):
        event = get_event_with_email_x_mailer_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_x_mailer_indicator_attribute(misp_event)

    def test_event_with_email_x_mailer_observable_attribute(self):
        event = get_event_with_email_x_mailer_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_x_mailer_observable_attribute(misp_event)

    def test_event_with_filename_indicator_attribute(self):
        event = get_event_with_filename_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_filename_indicator_attribute(misp_event)

    def test_event_with_filename_observable_attribute(self):
        event = get_event_with_filename_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_filename_observable_attribute(misp_event)

    def test_event_with_github_username_indicator_attribute(self):
        event = get_event_with_github_username_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_github_username_indicator_attribute(misp_event)

    def test_event_with_github_username_observable_attribute(self):
        event = get_event_with_github_username_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_github_username_observable_attribute(misp_event)

    def test_event_with_hash_composite_indicator_attributes(self):
        event = get_event_with_hash_composite_attributes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        stix_objects = self._run_indicators_tests(misp_event)
        for attribute, stix_objects, object_refs, _ in zip(*stix_objects):
            observed_data, observable, indicator = stix_objects
            _, observable_ref, _ = object_refs
            self._check_hash_composite_indicator_attribute(attribute, indicator)
            self._check_hash_composite_observable_attribute(
                observable_ref, observed_data, observable, attribute
            )

    def test_event_with_hash_composite_observable_attributes(self):
        event = get_event_with_hash_composite_attributes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        attributes, grouping_refs, observed_datas, observables = self._run_observables_tests(misp_event)
        for grouping_ref, observed_data, observable, attribute in zip(grouping_refs, observed_datas, observables, attributes):
            self._check_hash_composite_observable_attribute(grouping_ref, observed_data, observable, attribute)

    def test_event_with_hash_indicator_attributes(self):
        event = get_event_with_hash_attributes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        stix_objects = self._run_indicators_tests(misp_event)
        for attribute, objects, object_refs, _ in zip(*stix_objects):
            observed_data, observable, indicator = objects
            _, observable_ref, _ = object_refs
            self._check_hash_indicator_attribute(attribute, indicator)
            self._check_hash_observable_attribute(
                observable_ref, observed_data, observable, attribute
            )

    def test_event_with_hash_observable_attributes(self):
        event = get_event_with_hash_attributes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        attributes, grouping_refs, observed_datas, observables = self._run_observables_tests(misp_event)
        for grouping_ref, observed_data, observable, attribute in zip(grouping_refs, observed_datas, observables, attributes):
            self._check_hash_observable_attribute(grouping_ref, observed_data, observable, attribute)

    def test_event_with_hostname_indicator_attribute(self):
        event = get_event_with_hostname_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_hostname_indicator_attribute(misp_event)

    def test_event_with_hostname_observable_attribute(self):
        event = get_event_with_hostname_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_hostname_observable_attribute(misp_event)

    def test_event_with_http_indicator_attributes(self):
        event = get_event_with_http_attributes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        attributes, indicators = self._run_indicators_tests(misp_event, indicator_only=True)
        for attribute, indicator, feature in zip(attributes, indicators, self._http_features):
            self.assertEqual(
                indicator.pattern,
                f"[{self._http_prefix}.{feature} = '{attribute['value']}']"
            )

    def test_event_with_ip_indicator_attributes(self):
        event = get_event_with_ip_attributes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        stix_objects = self._run_indicators_tests(misp_event)
        for attribute, objects, object_refs, _ in zip(*stix_objects):
            observed_data, *observables, indicator = objects
            _, *observable_refs, _ = object_refs
            self._check_ip_indicator_attribute(attribute, indicator)
            self._check_ip_observable_attribute(
                attribute, observable_refs, observed_data, observables
            )

    def test_event_with_ip_observable_attributes(self):
        event = get_event_with_ip_attributes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        attributes, grouping_refs, observed_datas, observables = self._run_observables_tests(misp_event, index=3)
        for attribute, grouping_ref, observed_data, observable in zip(attributes, grouping_refs, observed_datas, observables):
            self._check_ip_observable_attribute(attribute, grouping_ref, observed_data, observable)

    def test_event_with_ip_port_indicator_attributes(self):
        event = get_event_with_ip_port_attributes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        stix_objects = self._run_indicators_tests(misp_event)
        for attribute, objects, object_refs, _ in zip(*stix_objects):
            observed_data, *observables, indicator = objects
            _, *observable_refs, _ = object_refs
            self._check_ip_port_indicator_attribute(attribute, indicator)
            self._check_ip_port_observable_attribute(
                attribute, observable_refs, observed_data, observables
            )

    def test_event_with_ip_port_observable_attributes(self):
        event = get_event_with_ip_port_attributes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        attributes, grouping_refs, observed_datas, observables = self._run_observables_tests(misp_event, index=3)
        for attribute, grouping_ref, observed_data, observable in zip(attributes, grouping_refs, observed_datas, observables):
            self._check_ip_port_observable_attribute(attribute, grouping_ref, observed_data, observable)

    def test_event_with_mac_address_indicator_attribute(self):
        event = get_event_with_mac_address_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_mac_address_indicator_attribute(misp_event)

    def test_event_with_mac_address_observable_attribute(self):
        event = get_event_with_mac_address_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_mac_address_observable_attribute(misp_event)

    def test_event_with_malware_sample_indicator_attribute(self):
        event = get_event_with_malware_sample_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_malware_sample_indicator_attribute(misp_event)

    def test_event_with_malware_sample_observable_attribute(self):
        event = get_event_with_malware_sample_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_malware_sample_observable_attribute(misp_event)

    def test_event_with_mutex_indicator_attribute(self):
        event = get_event_with_mutex_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_mutex_indicator_attribute(misp_event)

    def test_event_with_mutex_observable_attribute(self):
        event = get_event_with_mutex_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_mutex_observable_attribute(misp_event)

    def test_event_with_patterning_language_attributes(self):
        event = get_event_with_patterning_language_attributes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self.parser.parse_misp_event(misp_event)
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, *indicators = stix_objects
        identity_id = self._check_identity_features(identity, misp_event.orgc, misp_event.timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        for attribute, indicator, object_ref in zip(misp_event.attributes, indicators, object_refs):
            self._check_patterning_language_attribute(attribute, indicator, object_ref, identity_id)

    def test_event_with_port_indicator_attribute(self):
        event = get_event_with_port_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_port_indicator_attribute(misp_event)

    def test_event_with_regkey_indicator_attribute(self):
        event = get_event_with_regkey_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_regkey_indicator_attribute(misp_event)

    def test_event_with_regkey_observable_attribute(self):
        event = get_event_with_regkey_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_regkey_observable_attribute(misp_event)

    def test_event_with_regkey_value_indicator_attribute(self):
        event = get_event_with_regkey_value_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_regkey_value_indicator_attribute(misp_event)

    def test_event_with_regkey_value_observable_attribute(self):
        event = get_event_with_regkey_value_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_regkey_value_observable_attribute(misp_event)

    def test_event_with_regkey_value_attribute_no_separator(self):
        event = get_event_with_regkey_value_attribute_no_separator()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_regkey_value_attribute_no_separator(misp_event)

    def test_event_with_size_in_bytes_indicator_attribute(self):
        event = get_event_with_size_in_bytes_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_size_in_bytes_indicator_attribute(misp_event)

    def test_event_with_url_indicator_attributes(self):
        event = get_event_with_url_attributes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        stix_objects = self._run_indicators_tests(misp_event)
        for attribute, objects, object_refs, _ in zip(*stix_objects):
            observed_data, observable, indicator = objects
            _, observable_ref, _ = object_refs
            self._check_url_observable_attribute(
                observable_ref, observed_data, observable, attribute
            )
            self.assertEqual(indicator.pattern, f"[url:value = '{attribute['value']}']")

    def test_event_with_url_observable_attributes(self):
        event = get_event_with_url_attributes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        attributes, grouping_refs, observed_datas, observables = self._run_observables_tests(misp_event)
        for grouping_ref, observed_data, observable, attribute in zip(grouping_refs, observed_datas, observables, attributes):
            self._check_url_observable_attribute(grouping_ref, observed_data, observable, attribute)

    def test_event_with_vulnerability_attribute(self):
        event = get_event_with_vulnerability_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_vulnerability_attribute(misp_event)

    def test_event_with_x509_fingerprint_indicator_attributes(self):
        event = get_event_with_x509_fingerprint_attributes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        stix_objects = self._run_indicators_tests(misp_event)
        for attribute, objects, object_refs, _ in zip(*stix_objects):
            observed_data, observable, indicator = objects
            _, observable_ref, _ = object_refs
            self._check_x509_fingerprint_observable_attribute(
                observable_ref, observed_data, observable, attribute
            )
            hash_type = self.parser._mapping.hash_pattern_mapping(
                attribute['type'].split('-')[-1].upper()
            )
            self.assertEqual(
                indicator.pattern,
                f"[x509-certificate:hashes.{self.parser._quote_segment(hash_type)} = '{attribute['value']}']"
            )

    def test_event_with_x509_fingerprint_observable_attributes(self):
        event = get_event_with_x509_fingerprint_attributes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        attributes, grouping_refs, observed_datas, observables = self._run_observables_tests(misp_event)
        for grouping_ref, observed_data, observable, attribute in zip(grouping_refs, observed_datas, observables, attributes):
            self._check_x509_fingerprint_observable_attribute(grouping_ref, observed_data, observable, attribute)


class TestSTIX21ObjectsExport(TestSTIX21GenericExport):
    def _check_account_observable_objects(self, misp_objects, observables, object_refs):
        for object_ref, observable, misp_object in zip(object_refs, observables, misp_objects):
            self._assert_multiple_equal(
                observable[1].id, object_ref[1],
                f"user-account--{misp_object['uuid']}"
            )
        gitlab_object, telegram_object = misp_objects
        gitlab, telegram = observables
        gitlab_id, name, username = (attribute['value'] for attribute in gitlab_object['Attribute'])
        gitlab = gitlab[1]
        self.assertEqual(gitlab.type, 'user-account')
        self.assertEqual(gitlab.account_type, 'gitlab')
        self.assertEqual(gitlab.user_id, gitlab_id)
        self.assertEqual(gitlab.display_name, name)
        self.assertEqual(gitlab.account_login, username)
        telegram_id, username, phone1, phone2 = (attribute['value'] for attribute in telegram_object['Attribute'])
        telegram = telegram[1]
        self.assertEqual(telegram.type, 'user-account')
        self.assertEqual(telegram.account_type, 'telegram')
        self.assertEqual(telegram.user_id, telegram_id)
        self.assertEqual(telegram.account_login, username)
        self.assertEqual(self._misp_extension(telegram)['phone'], [phone1, phone2])

    def _check_account_with_attachment_observable_objects(self, misp_objects, observables, object_refs):
        for object_ref, observable, misp_object in zip(object_refs, observables, misp_objects):
            self._assert_multiple_equal(
                observable[1].id, object_ref[1],
                f"user-account--{misp_object['uuid']}"
            )
        facebook_account, github_user, parler_account, reddit_account, twitter_account = misp_objects
        facebook, github, parler, reddit, twitter = observables
        account_id, account_name, link, user_avatar = facebook_account['Attribute']
        facebook = facebook[1]
        self.assertEqual(facebook.type, 'user-account')
        self.assertEqual(facebook.account_type, 'facebook')
        self.assertEqual(facebook.user_id, account_id['value'])
        self.assertEqual(facebook.account_login, account_name['value'])
        facebook_extension = self._misp_extension(facebook)
        self.assertEqual(facebook_extension['link'], link['value'])
        self.assertEqual(
            facebook_extension['user_avatar']['value'], user_avatar['value']
        )
        data = user_avatar['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(facebook_extension['user_avatar']['data'], data)
        github_id, username, fullname, organisation, image = (attribute['value'] for attribute in github_user['Attribute'])
        github = github[1]
        self.assertEqual(github.type, 'user-account')
        self.assertEqual(github.account_type, 'github')
        self.assertEqual(github.user_id, github_id)
        self.assertEqual(github.account_login, username)
        self.assertEqual(github.display_name, fullname)
        github_extension = self._misp_extension(github)
        self.assertEqual(github_extension['organisation'], organisation)
        self.assertEqual(github_extension['profile_image']['value'], image)
        data = github_user['Attribute'][-1]['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(github_extension['profile_image']['data'], data)
        parler_id, parler_name, human, profile_photo = (attribute['value'] for attribute in parler_account['Attribute'])
        parler = parler[1]
        self.assertEqual(parler.type, 'user-account')
        self.assertEqual(parler.account_type, 'parler')
        self.assertEqual(parler.user_id, parler_id)
        self.assertEqual(parler.account_login, parler_name)
        parler_extension = self._misp_extension(parler)
        self.assertEqual(parler_extension['human'], human)
        self.assertEqual(parler_extension['profile_photo']['value'], profile_photo)
        data = parler_account['Attribute'][-1]['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(parler_extension['profile_photo']['data'], data)
        reddit_id, reddit_name, description, account_avatar = (attribute['value'] for attribute in reddit_account['Attribute'])
        reddit = reddit[1]
        self.assertEqual(reddit.type, 'user-account')
        self.assertEqual(reddit.account_type, 'reddit')
        self.assertEqual(reddit.user_id, reddit_id)
        self.assertEqual(reddit.account_login, reddit_name)
        reddit_extension = self._misp_extension(reddit)
        self.assertEqual(reddit_extension['description'], description)
        self.assertEqual(reddit_extension['account_avatar']['value'], account_avatar)
        data = reddit_account['Attribute'][-1]['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(reddit_extension['account_avatar']['data'], data)
        _id, name, displayed_name, followers, profile_image = twitter_account['Attribute']
        twitter = twitter[1]
        self.assertEqual(twitter.type, 'user-account')
        self.assertEqual(twitter.account_type, 'twitter')
        self.assertEqual(twitter.user_id, _id['value'])
        self.assertEqual(twitter.account_login, name['value'])
        self.assertEqual(twitter.display_name, displayed_name['value'])
        twitter_extension = self._misp_extension(twitter)
        self.assertEqual(twitter_extension['followers'], followers['value'])
        self.assertEqual(twitter_extension['profile_image']['value'], profile_image['value'])
        data = profile_image['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(twitter_extension['profile_image']['data'], data)

    def _check_android_app_observable_object(self, misp_object, software, object_ref):
        name, certificate, domain = (
            attribute['value'] for attribute in misp_object['Attribute']
        )
        self.assertEqual(software.type, 'software')
        self._assert_multiple_equal(
            software.id, object_ref, f"software--{misp_object['uuid']}"
        )
        self.assertEqual(software.name, name)
        self.assertEqual(self._misp_extension(software)['certificate'], certificate)
        self.assertEqual(self._misp_extension(software)['domain'], domain)

    def _check_asn_observable_object(self, misp_object, autonomous_system, object_ref):
        asn, description, subnet1, subnet2 = (
            attribute['value'] for attribute in misp_object['Attribute']
        )
        self._assert_multiple_equal(
            autonomous_system.id, object_ref,
            f"autonomous-system--{misp_object['uuid']}"
        )
        self.assertEqual(autonomous_system.type, 'autonomous-system')
        self.assertEqual(autonomous_system.number, int(asn))
        self.assertEqual(autonomous_system.name, description)
        self.assertEqual(
            self._misp_extension(autonomous_system)['subnet_announced'],
            [subnet1, subnet2]
        )

    def _check_cpe_asset_observable_object(self, misp_object, software, object_ref):
        cpe, language, product, vendor, version, description = (
            attribute['value'] for attribute in misp_object['Attribute']
        )
        self._assert_multiple_equal(
            software.id, object_ref, f"software--{misp_object['uuid']}"
        )
        self.assertEqual(software.type, 'software')
        self.assertEqual(software.cpe, cpe)
        self.assertEqual(software.name, product)
        self.assertEqual(software.languages, [language])
        self.assertEqual(software.vendor, vendor)
        self.assertEqual(software.version, version)
        self.assertEqual(self._misp_extension(software)['description'], description)

    def _check_credential_observable_object(self, misp_object, user_account, object_ref):
        text, username, password, *attributes = misp_object['Attribute']
        self._assert_multiple_equal(
            user_account.id, object_ref,
            f"user-account--{misp_object['uuid']}"
        )
        self.assertEqual(user_account.type, 'user-account')
        self.assertEqual(user_account.user_id, username['value'])
        self.assertEqual(user_account.credential, password['value'])
        for attribute in (text, *attributes):
            self.assertEqual(
                self._misp_extension(user_account)[attribute['object_relation']],
                attribute['value']
            )

    def _check_artifact_url_observable_object(
            self, misp_object, observable, object_ref):
        md5, sha256, url, mime_type = misp_object['Attribute']
        self._assert_multiple_equal(
            observable.id, object_ref, f"artifact--{misp_object['uuid']}"
        )
        self.assertEqual(observable.type, 'artifact')
        self.assertEqual(observable.hashes['MD5'], md5['value'])
        self.assertEqual(observable.hashes['SHA-256'], sha256['value'])
        self.assertEqual(observable.url, url['value'])
        self.assertEqual(observable.mime_type, mime_type['value'])

    def _test_event_with_artifact_url_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_artifact_url_observable_object(
            misp_object, observables[0], object_refs[0]
        )
        md5, sha256, url, _mime_type = misp_object['Attribute']
        md5_p, sha256_p, url_p = pattern[1:-1].split(' AND ')
        self.assertEqual(md5_p, f"artifact:hashes.MD5 = '{md5['value']}'")
        self.assertEqual(
            sha256_p, f"artifact:hashes.'SHA-256' = '{sha256['value']}'"
        )
        self.assertEqual(url_p, f"artifact:url = '{url['value']}'")

    def _test_event_with_artifact_url_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_artifact_url_observable_object(
            misp_object, observables[0], object_refs[0]
        )

    def _check_artifact_payload_observable_object(
            self, misp_object, observable, object_ref):
        (md5, sha256, payload_bin, mime_type, encryption_algorithm,
         decryption_key) = misp_object['Attribute']
        self._assert_multiple_equal(
            observable.id, object_ref, f"artifact--{misp_object['uuid']}"
        )
        self.assertEqual(observable.type, 'artifact')
        self.assertEqual(observable.hashes['MD5'], md5['value'])
        self.assertEqual(observable.hashes['SHA-256'], sha256['value'])
        data = payload_bin['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(observable.payload_bin, data)
        self.assertEqual(observable.mime_type, mime_type['value'])
        self.assertEqual(
            observable.encryption_algorithm, encryption_algorithm['value']
        )
        self.assertEqual(observable.decryption_key, decryption_key['value'])

    def _test_event_with_artifact_payload_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_artifact_payload_observable_object(
            misp_object, observables[0], object_refs[0]
        )

    def _test_event_with_artifact_payload_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_artifact_payload_observable_object(
            misp_object, observables[0], object_refs[0]
        )
        md5, sha256 = misp_object['Attribute'][:2]
        md5_p, sha256_p = pattern[1:-1].split(' AND ')
        self.assertEqual(md5_p, f"artifact:hashes.MD5 = '{md5['value']}'")
        self.assertEqual(
            sha256_p, f"artifact:hashes.'SHA-256' = '{sha256['value']}'"
        )

    def _check_directory_observable_object(self, misp_object, observable, object_ref):
        path, path_enc, ctime, mtime, atime = misp_object['Attribute']
        self._assert_multiple_equal(
            observable.id, object_ref, f"directory--{misp_object['uuid']}"
        )
        self.assertEqual(observable.type, 'directory')
        self.assertEqual(observable.path, path['value'])
        self.assertEqual(observable.path_enc, path_enc['value'])
        self.assertEqual(observable.ctime, self._datetime_from_str(ctime['value']))
        self.assertEqual(observable.mtime, self._datetime_from_str(mtime['value']))
        self.assertEqual(observable.atime, self._datetime_from_str(atime['value']))

    def _check_registry_key_value_observable_object(
            self, misp_object, observable, object_ref):
        name, data, data_type, *_ = misp_object['Attribute']
        self._assert_multiple_equal(
            observable.id, object_ref,
            f"windows-registry-key--{misp_object['uuid']}"
        )
        self.assertEqual(observable.type, 'windows-registry-key')
        registry_value = observable['values'][0]
        self.assertEqual(registry_value.name, name['value'])
        self.assertEqual(registry_value.data, data['value'])
        self.assertEqual(registry_value.data_type, data_type['value'])

    def _check_domain_ip_observable_object(self, misp_object, observables, object_refs):
        _domain, hostname, _ip, port = misp_object['Attribute']
        domain_ref, ip_ref = object_refs
        domain_, address = observables
        self._assert_multiple_equal(
            domain_.id, domain_ref, f"domain-name--{misp_object['uuid']}"
        )
        self.assertEqual(domain_.type, 'domain-name')
        self.assertEqual(domain_.value, _domain['value'])
        self.assertEqual(self._misp_extension(domain_)['hostname'], hostname['value'])
        self.assertEqual(self._misp_extension(domain_)['port'], port['value'])
        self._assert_multiple_equal(
            address.id, domain_.resolves_to_refs[0], ip_ref,
            f"ipv4-addr--{_ip['uuid']}"
        )
        self.assertEqual(address.type, 'ipv4-addr')
        self.assertEqual(address.value, _ip['value'])

    def _check_email_observable_object(self, misp_object, observables, object_refs):
        (_from, _from_dn, _to, _to_dn, _cc1, _cc1_dn, _cc2, _cc2_dn, _bcc,
         _bcc_dn, _reply_to, _subject, _attachment1, _attachment2, _x_mailer,
         _user_agent, _boundary, _message_id) = misp_object['Attribute']
        (message, address1, address2, address3,
         address4, address5, file1, file2) = observables
        (message_ref, address1_ref, address2_ref, address3_ref,
         address4_ref, address5_ref, file1_ref, file2_ref) = object_refs
        self._assert_multiple_equal(
            message.id, message_ref, f"email-message--{misp_object['uuid']}"
        )
        self.assertEqual(message.type, 'email-message')
        self.assertEqual(message.is_multipart, True)
        self.assertEqual(message.subject, _subject['value'])
        self.assertEqual(message.message_id, _message_id['value'])
        additional_header = message.additional_header_fields
        self.assertEqual(additional_header['Reply-To'], _reply_to['value'])
        self.assertEqual(additional_header['X-Mailer'], _x_mailer['value'])
        self.assertEqual(self._misp_extension(message)['mime_boundary'], _boundary['value'])
        self.assertEqual(self._misp_extension(message)['user_agent'], _user_agent['value'])
        self.assertEqual(message.from_ref, address1_ref)
        self.assertEqual(message.to_refs, [address2_ref])
        self.assertEqual(message.cc_refs, [address3_ref, address4_ref])
        self.assertEqual(message.bcc_refs, [address5_ref])
        self._assert_multiple_equal(
            message.from_ref, address1.id, address1_ref,
            f"email-addr--{_from['uuid']}"
        )
        self._check_email_address(address1, _from['value'], display_name=_from_dn['value'])
        self._assert_multiple_equal(
            message.to_refs[0], address2.id, address2_ref,
            f"email-addr--{_to['uuid']}"
        )
        self._check_email_address(address2, _to['value'], display_name=_to_dn['value'])
        self._assert_multiple_equal(
            message.cc_refs[0], address3.id, address3_ref,
            f"email-addr--{_cc1['uuid']}"
        )
        self._check_email_address(address3, _cc1['value'], display_name=_cc1_dn['value'])
        self._assert_multiple_equal(
            message.cc_refs[1], address4.id, address4_ref,
            f"email-addr--{_cc2['uuid']}"
        )
        self._check_email_address(address4, _cc2['value'], display_name=_cc2_dn['value'])
        self._assert_multiple_equal(
            message.bcc_refs[0], address5.id, address5_ref,
            f"email-addr--{_bcc['uuid']}"
        )
        self._check_email_address(address5, _bcc['value'], display_name=_bcc_dn['value'])
        body1, body2 = message.body_multipart
        self.assertEqual(
            body1['content_disposition'],
            f"attachment; filename='{_attachment1['value']}'"
        )
        self.assertEqual(
            body2['content_disposition'],
            f"attachment; filename='{_attachment2['value']}'"
        )
        self._assert_multiple_equal(
            body1['body_raw_ref'], file1.id, file1_ref,
            f"file--{_attachment1['uuid']}"
        )
        self.assertEqual(file1.type, 'file')
        self.assertEqual(file1.name, _attachment1['value'])
        self._assert_multiple_equal(
            body2['body_raw_ref'], file2.id, file2_ref,
            f"file--{_attachment2['uuid']}"
        )
        self.assertEqual(file2.type, 'file')
        self.assertEqual(file2.name, _attachment2['value'])

    def _check_email_with_display_names_observable_object(self, misp_object, observables, object_refs):
        _from, _from_name, _to, _to_name, _cc1, _cc2_name, _bcc, _bcc_name = misp_object['Attribute']
        message, from_, to_, cc_, bcc_ = observables
        message_ref, from_ref, to_ref, cc_ref, bcc_ref = object_refs
        self._assert_multiple_equal(
            message.id, message_ref, f"email-message--{misp_object['uuid']}"
        )
        self.assertEqual(message.type, 'email-message')
        self.assertEqual(message.is_multipart, False)
        self._assert_multiple_equal(
            message.from_ref, from_.id, from_ref, f"email-addr--{_from['uuid']}"
        )
        self._check_email_address(from_, _from['value'], display_name=_from_name['value'])
        self._assert_multiple_equal(
            message.to_refs[0], to_.id, to_ref, f"email-addr--{_to['uuid']}"
        )
        self._check_email_address(to_, _to['value'], display_name=_to_name['value'])
        self._assert_multiple_equal(
            message.cc_refs[0], cc_.id, cc_ref, f"email-addr--{_cc1['uuid']}"
        )
        self._check_email_address(cc_, _cc1['value'])
        self.assertEqual(self._misp_extension(message)['cc_display_name'], _cc2_name['value'])
        self._assert_multiple_equal(
            message.bcc_refs[0], bcc_.id, bcc_ref, f"email-addr--{_bcc['uuid']}"
        )
        self._check_email_address(bcc_, _bcc['value'], display_name=_bcc_name['value'])

    def _check_file_and_pe_observable_object(self, _file, file_object, pe, section):
        filename, md5, sha1, sha256, size, entropy = (
            attribute['value'] for attribute in file_object['Attribute']
        )
        self.assertEqual(_file.type, 'file')
        self.assertEqual(_file.name, filename)
        hashes = _file.hashes
        self.assertEqual(hashes['MD5'], md5)
        self.assertEqual(hashes['SHA-1'], sha1)
        self.assertEqual(hashes['SHA-256'], sha256)
        self.assertEqual(_file.size, int(size))
        self.assertEqual(self._misp_extension(_file)['entropy'], entropy)
        self._check_pe_and_section_observable(_file, pe, section)

    def _check_file_observable_object(self, misp_object, observables, object_refs):
        (_malware_sample, _filename, _md5, _sha1, _sha256, _size, _attachment,
         _path, _encoding, ctime, mtime) = misp_object['Attribute']
        _file, directory, artifact = observables
        file_ref, directory_ref, artifact_ref = object_refs
        self._assert_multiple_equal(
            _file.id, file_ref, f"file--{misp_object['uuid']}"
        )
        self.assertEqual(_file.type, 'file')
        self.assertEqual(_file.size, int(_size['value']))
        self.assertEqual(_file.name, _filename['value'])
        self.assertEqual(_file.name_enc, _encoding['value'])
        creation_time = ctime['value']
        if not isinstance(creation_time, datetime):
            creation_time = self._datetime_from_str(creation_time)
        self.assertEqual(_file.ctime, creation_time)
        modification_time = mtime['value']
        if not isinstance(modification_time, datetime):
            modification_time = self._datetime_from_str(modification_time)
        self.assertEqual(_file.mtime, modification_time)
        hashes = _file.hashes
        self.assertEqual(hashes['MD5'], _md5['value'])
        self.assertEqual(hashes['SHA-1'], _sha1['value'])
        self.assertEqual(hashes['SHA-256'], _sha256['value'])
        attachment = self._misp_extension(_file)['attachment']
        self.assertEqual(attachment['value'], _attachment['value'])
        data = _attachment['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(attachment['data'], data)
        self.assertEqual(_file.content_ref, artifact_ref)
        self._assert_multiple_equal(
            _file.parent_directory_ref, directory.id, directory_ref,
            f"directory--{_path['uuid']}"
        )
        self.assertEqual(directory.type, 'directory')
        self.assertEqual(directory.path, _path['value'])
        self._assert_multiple_equal(
            _file.content_ref, artifact.id, artifact_ref,
            f"artifact--{_malware_sample['uuid']}"
        )
        self.assertEqual(artifact.type, 'artifact')
        data = _malware_sample['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(artifact.payload_bin, data)
        filename, md5 = _malware_sample['value'].split('|')
        self.assertEqual(artifact.hashes['MD5'], md5)
        self.assertEqual(self._misp_extension(artifact)['filename'], filename)

    def _check_file_observable_object_attachment_only(
            self, misp_object, observables, object_refs):
        _filename, _md5, _attachment = misp_object['Attribute']
        _file, artifact = observables
        file_ref, artifact_ref = object_refs
        self._assert_multiple_equal(
            _file.id, file_ref, f"file--{misp_object['uuid']}"
        )
        self.assertEqual(_file.type, 'file')
        self.assertEqual(_file.name, _filename['value'])
        self.assertEqual(_file.hashes['MD5'], _md5['value'])
        self._assert_multiple_equal(
            _file.content_ref, artifact.id, artifact_ref,
            f"artifact--{_attachment['uuid']}"
        )
        self.assertEqual(artifact.type, 'artifact')
        data = _attachment['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(artifact.payload_bin, data)

    def _check_hashlookup_observable_object(self, misp_object, observable, object_ref):
        (filename, filesize, known_malicious, md5, sha1, sha256, ssdeep, tlsh,
         package_name, package_version, package_release, package_arch,
         package_description, package_maintainer, source) = misp_object['Attribute']
        self._assert_multiple_equal(
            observable.id, object_ref, f"file--{misp_object['uuid']}"
        )
        self.assertEqual(observable.type, 'file')
        self.assertEqual(observable.name, filename['value'])
        self.assertEqual(observable.size, int(filesize['value']))
        hashes = observable.hashes
        self.assertEqual(hashes['MD5'], md5['value'])
        self.assertEqual(hashes['SHA-1'], sha1['value'])
        self.assertEqual(hashes['SHA-256'], sha256['value'])
        self.assertEqual(hashes['SSDEEP'], ssdeep['value'])
        self.assertEqual(hashes['TLSH'], tlsh['value'])
        extension = self._misp_extension(observable)
        self.assertEqual(extension['knownmalicious'], known_malicious['value'])
        self.assertEqual(extension['packagename'], package_name['value'])
        self.assertEqual(extension['packageversion'], package_version['value'])
        self.assertEqual(extension['packagerelease'], package_release['value'])
        self.assertEqual(extension['packagearch'], package_arch['value'])
        self.assertEqual(extension['packagedescription'], package_description['value'])
        self.assertEqual(extension['packagemaintainer'], package_maintainer['value'])
        self.assertEqual(extension['source'], source['value'])
        self._check_extension_property_names(observable)

    def _check_http_request_observable_object(self, misp_object, observables, object_refs):
        ip_src, ip_dst, host, method, user_agent, uri, url, content = misp_object['Attribute']
        network_traffic, src_address, dst_address, domain_name = observables
        network_traffic_ref, src_address_ref, dst_address_ref, domain_name_ref = object_refs
        self.assertEqual(network_traffic.type, 'network-traffic')
        self._assert_multiple_equal(
            network_traffic.id, network_traffic_ref,
            f"network-traffic--{misp_object['uuid']}"
        )
        extension = network_traffic.extensions['http-request-ext']
        self.assertEqual(extension.request_method, method['value'])
        self.assertEqual(extension.request_value, uri['value'])
        self.assertEqual(extension.request_header['Content-Type'], content['value'])
        self.assertEqual(extension.request_header['User-Agent'], user_agent['value'])
        self.assertEqual(self._misp_extension(network_traffic)['url'], url['value'])
        self.assertEqual(src_address.type, 'ipv4-addr')
        self._assert_multiple_equal(
            src_address.id, src_address_ref, network_traffic.src_ref,
            f"ipv4-addr--{ip_src['uuid']}"
        )
        self.assertEqual(src_address.value, ip_src['value'])
        self.assertEqual(dst_address.type, 'ipv4-addr')
        self._assert_multiple_equal(
            dst_address.id, dst_address_ref, network_traffic.dst_ref,
            domain_name.resolves_to_refs[0], f"ipv4-addr--{ip_dst['uuid']}"
        )
        self.assertEqual(dst_address.value, ip_dst['value'])
        self.assertEqual(domain_name.type, 'domain-name')
        self._assert_multiple_equal(
            domain_name.id, domain_name_ref, f"domain-name--{host['uuid']}"
        )
        self.assertEqual(domain_name.value, host['value'])

    def _check_image_observable_object(self, misp_object, observables, object_refs):
        attachment, filename, url, text = misp_object['Attribute']
        _file, artifact = observables
        file_ref, artifact_ref = object_refs
        self.assertEqual(_file.type, 'file')
        self._assert_multiple_equal(
            _file.id, file_ref, f"file--{misp_object['uuid']}"
        )
        self.assertEqual(_file.name, filename['value'])
        self._assert_multiple_equal(
            _file.content_ref, artifact.id, artifact_ref,
            f"artifact--{attachment['uuid']}"
        )
        self.assertEqual(artifact.type, 'artifact')
        data = attachment['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(artifact.payload_bin, data)
        self.assertEqual(artifact.mime_type, 'image/png')
        extension = self._misp_extension(artifact)
        self.assertEqual(extension['url'], url['value'])
        self.assertEqual(extension['filename'], attachment['value'])
        self.assertEqual(self._misp_extension(_file)['image_text'], text['value'])

    def _check_ip_port_observable_object(self, misp_object, observables, object_refs):
        ip, port, domain, first_seen = misp_object['Attribute']
        network_traffic_ref, address_ref = object_refs
        network_traffic, address_object = observables
        self._assert_multiple_equal(
            network_traffic.id, network_traffic_ref,
            f"network-traffic--{misp_object['uuid']}"
        )
        self.assertEqual(network_traffic.type, 'network-traffic')
        self.assertEqual(network_traffic.dst_port, int(port['value']))
        timestamp = first_seen['value']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_str(timestamp)
        self.assertEqual(network_traffic.start, timestamp)
        self.assertIn('ipv4', network_traffic.protocols)
        self.assertEqual(self._misp_extension(network_traffic)['domain'], domain['value'])
        self._assert_multiple_equal(
            network_traffic.dst_ref, address_object.id, address_ref,
            f"ipv4-addr--{ip['uuid']}"
        )
        self.assertEqual(address_object.type, 'ipv4-addr')
        self.assertEqual(address_object.value, ip['value'])

    def _check_lnk_observable_object(self, misp_object, observables, object_refs):
        (filename, fullpath, md5, sha1, sha256, malware_sample, size_in_bytes,
         creation, modification, access) = misp_object['Attribute']
        file_ref, directory_ref, artifact_ref = object_refs
        _file, directory, artifact = observables
        self.assertEqual(_file.type, 'file')
        self._assert_multiple_equal(
            _file.id, file_ref, f"file--{misp_object['uuid']}"
        )
        self.assertEqual(_file.name, filename['value'])
        self.assertEqual(_file.hashes['MD5'], md5['value'])
        self.assertEqual(_file.hashes['SHA-1'], sha1['value'])
        self.assertEqual(_file.hashes['SHA-256'], sha256['value'])
        self.assertEqual(_file.size, int(size_in_bytes['value']))
        creation_time = creation['value']
        if not isinstance(creation_time, datetime):
            creation_time = self._datetime_from_str(creation_time)
        self.assertEqual(_file.ctime, creation_time)
        modification_time = modification['value']
        if not isinstance(modification_time, datetime):
            modification_time = self._datetime_from_str(modification_time)
        self.assertEqual(_file.mtime, modification_time)
        access_time = access['value']
        if not isinstance(access_time, datetime):
            access_time = self._datetime_from_str(access_time)
        self.assertEqual(_file.atime, access_time)
        self.assertEqual(directory.type, 'directory')
        self._assert_multiple_equal(
            _file.parent_directory_ref, directory.id, directory_ref,
            f"directory--{fullpath['uuid']}"
        )
        self.assertEqual(directory.path, fullpath['value'])
        self.assertEqual(artifact.type, 'artifact')
        self._assert_multiple_equal(
            _file.content_ref, artifact.id, artifact_ref,
            f"artifact--{malware_sample['uuid']}"
        )
        data = malware_sample['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(artifact.payload_bin, data)
        self.assertEqual(artifact.mime_type, 'application/zip')
        filename, md5 = malware_sample['value'].split('|')
        self.assertEqual(self._misp_extension(artifact)['filename'], filename)
        self.assertEqual(artifact.hashes['MD5'], md5)

    def _check_mutex_observable_object(self, misp_object, mutex, object_ref):
        name, description, _os = (
            attribute['value'] for attribute in misp_object['Attribute']
        )
        self._assert_multiple_equal(
            mutex.id,object_ref, f"mutex--{misp_object['uuid']}"
        )
        self.assertEqual(mutex.type, 'mutex')
        self.assertEqual(mutex.name, name)
        self.assertEqual(self._misp_extension(mutex)['description'], description)
        self.assertEqual(self._misp_extension(mutex)['operating_system'], _os)

    def _check_netflow_observable_object(self, misp_object, observables, object_refs):
        (ip_src, ip_dst, src_as, dst_as, src_port, dst_port,
         protocol, first_seen, tcp_flags) = misp_object['Attribute']
        network_traffic, src_address, src_autonomous_system, dst_address, dst_autonomous_system = observables
        network_traffic_ref, src_address_ref, src_autonomous_system_ref, dst_address_ref, dst_autonomous_system_ref = object_refs
        self.assertEqual(network_traffic.type, 'network-traffic')
        self._assert_multiple_equal(
            network_traffic.id, network_traffic_ref,
            f"network-traffic--{misp_object['uuid']}"
        )
        timestamp = first_seen['value']
        if isinstance(timestamp, str):
            timestamp = self._datetime_from_str(timestamp)
        self.assertEqual(network_traffic.start, timestamp)
        self.assertEqual(network_traffic.src_port, int(src_port['value']))
        self.assertEqual(network_traffic.dst_port, int(dst_port['value']))
        self.assertEqual(set(network_traffic.protocols), {protocol['value'].lower(), 'tcp'})
        self.assertEqual(network_traffic.extensions['tcp-ext'].src_flags_hex, tcp_flags['value'])
        self._assert_multiple_equal(
            src_address.type, dst_address.type, 'ipv4-addr'
        )
        self._assert_multiple_equal(
            src_autonomous_system.type, dst_autonomous_system.type,
            'autonomous-system'
        )
        self._assert_multiple_equal(
            network_traffic.src_ref, src_address.id, src_address_ref,
            f"ipv4-addr--{ip_src['uuid']}"
        )
        self.assertEqual(src_address.value, ip_src['value'])
        self._assert_multiple_equal(
            src_address.belongs_to_refs[0], src_autonomous_system.id,
            src_autonomous_system_ref, f"autonomous-system--{src_as['uuid']}"
        )
        self.assertEqual(src_autonomous_system.number, self._parse_AS_value(src_as['value']))
        self._assert_multiple_equal(
            network_traffic.dst_ref, dst_address.id, dst_address_ref,
            f"ipv4-addr--{ip_dst['uuid']}"
        )
        self.assertEqual(dst_address.value, ip_dst['value'])
        self._assert_multiple_equal(
            dst_address.belongs_to_refs[0], dst_autonomous_system.id,
            dst_autonomous_system_ref, f"autonomous-system--{dst_as['uuid']}"
        )
        self.assertEqual(dst_autonomous_system.number, self._parse_AS_value(dst_as['value']))

    def _check_network_connection_observable_object(self, misp_object, observables, object_refs):
        ip_src, ip_dst, src_port, dst_port, hostname, layer3, layer4, layer7 = (
            attribute['value'] for attribute in misp_object['Attribute']
        )
        network_traffic, address1, address2 = observables
        network_traffic_ref, address1_ref, address2_ref = object_refs
        self._assert_multiple_equal(
            network_traffic.id, network_traffic_ref,
            f"network-traffic--{misp_object['uuid']}"
        )
        self.assertEqual(network_traffic.type, 'network-traffic')
        self.assertEqual(network_traffic.src_port, int(src_port))
        self.assertEqual(network_traffic.dst_port, int(dst_port))
        self.assertEqual(
            network_traffic.protocols,
            [layer3.lower(), layer4.lower(), layer7.lower()]
        )
        self.assertEqual(self._misp_extension(network_traffic)['hostname_dst'], hostname)
        self._assert_multiple_equal(
            network_traffic.src_ref, address1.id, address1_ref
        )
        self.assertEqual(address1.type, 'ipv4-addr')
        self.assertEqual(address1.value, ip_src)
        self._assert_multiple_equal(
            network_traffic.dst_ref, address2.id, address2_ref
        )
        self.assertEqual(address2.type, 'ipv4-addr')
        self.assertEqual(address2.value, ip_dst)

    def _check_network_socket_observable_object(self, misp_object, observables, object_refs):
        (ip_src, ip_dst, src_port, dst_port, hostname, address_family,
         domain_family, socket_type, state, protocol) = misp_object['Attribute']
        network_traffic, address1, address2 = observables
        network_traffic_ref, address1_ref, address2_ref = object_refs
        self._assert_multiple_equal(
            network_traffic.id, network_traffic_ref,
            f"network-traffic--{misp_object['uuid']}"
        )
        self.assertEqual(network_traffic.type, 'network-traffic')
        self.assertEqual(network_traffic.src_port, int(src_port['value']))
        self.assertEqual(network_traffic.dst_port, int(dst_port['value']))
        self.assertEqual(network_traffic.protocols, [protocol['value'].lower()])
        socket_ext = network_traffic.extensions['socket-ext']
        self.assertEqual(socket_ext.address_family, address_family['value'])
        self.assertEqual(socket_ext.socket_type, socket_type['value'])
        self.assertEqual(getattr(socket_ext, f"is_{state['value']}"), True)
        self.assertEqual(self._misp_extension(network_traffic)['domain_family'], domain_family['value'])
        self.assertEqual(self._misp_extension(network_traffic)['hostname_dst'], hostname['value'])
        self._assert_multiple_equal(
            network_traffic.src_ref, address1.id, address1_ref,
            f"ipv4-addr--{ip_src['uuid']}"
        )
        self.assertEqual(address1.type, 'ipv4-addr')
        self.assertEqual(address1.value, ip_src['value'])
        self._assert_multiple_equal(
            network_traffic.dst_ref, address2.id, address2_ref,
            f"ipv4-addr--{ip_dst['uuid']}"
        )
        self.assertEqual(address2.type, 'ipv4-addr')
        self.assertEqual(address2.value, ip_dst['value'])

    def _check_process_observable_object(self, misp_object, observables, object_refs):
        (pid, child_pid, parent_pid, name, image, parent_image, port,
         _, command_line, parent_name) = misp_object['Attribute']
        process, parent_image_object, parent_process, child_process, image_object = observables
        process_ref, parent_image_ref, parent_ref, child_ref, image_ref = object_refs
        self._assert_multiple_equal(
            process.id, process_ref, f"process--{misp_object['uuid']}"
        )
        self.assertEqual(process.type, 'process')
        self.assertEqual(process.pid, int(pid['value']))
        self.assertEqual(process.is_hidden, True)
        self.assertEqual(self._misp_extension(process)['name'], name['value'])
        self.assertEqual(self._misp_extension(process)['port'], port['value'])
        self._assert_multiple_equal(
            parent_process.image_ref, parent_image_object.id,
            parent_image_ref, f"file--{parent_image['uuid']}"
        )
        self.assertEqual(parent_image_object.type, 'file')
        self.assertEqual(parent_image_object.name, parent_image['value'])
        self._assert_multiple_equal(
            process.parent_ref, parent_process.id, parent_ref,
            f"process--{parent_pid['uuid']}"
        )
        self.assertEqual(parent_process.type, 'process')
        self.assertEqual(parent_process.pid, int(parent_pid['value']))
        self.assertEqual(parent_process.command_line, command_line['value'])
        self.assertEqual(self._misp_extension(parent_process)['process_name'], parent_name['value'])
        self._assert_multiple_equal(
            process.child_refs[0], child_process.id, child_ref,
            f"process--{child_pid['uuid']}"
        )
        self.assertEqual(child_process.type, 'process')
        self.assertEqual(child_process.pid, int(child_pid['value']))
        self._assert_multiple_equal(
            process.image_ref, image_object.id, image_ref,
            f"file--{image['uuid']}"
        )
        self.assertEqual(image_object.type, 'file')
        self.assertEqual(image_object.name, image['value'])

    def _check_registry_key_observable_object(self, misp_object, registry_key, object_ref):
        key, hive, name, data, data_type, modified = (
            attribute['value'] for attribute in misp_object['Attribute']
        )
        self._assert_multiple_equal(
            registry_key.id, object_ref,
            f"windows-registry-key--{misp_object['uuid']}"
        )
        self.assertEqual(registry_key.type, 'windows-registry-key')
        self.assertEqual(registry_key.key, key)
        if not isinstance(modified, datetime):
            modified = self._datetime_from_str(modified)
        self.assertEqual(
            registry_key.modified_time.timestamp(),
            modified.timestamp()
        )
        self.assertEqual(self._misp_extension(registry_key)['hive'], hive)
        registry_value = registry_key['values'][0]
        self.assertEqual(registry_value.data, data)
        self.assertEqual(registry_value.data_type, data_type)
        self.assertEqual(registry_value.name, name)

    def _check_SCO(self, observable_object, attribute, reference, feature):
        self.assertEqual(observable_object.id, reference)
        self.assertEqual(observable_object.type, feature)
        self.assertEqual(observable_object.id, f"{feature}--{attribute['uuid']}")
        self.assertEqual(observable_object.value, attribute['value'])

    def _check_url_observable_object(self, misp_object, url_object, object_ref):
        url, domain, host, ip, port = (
            attribute['value'] for attribute in misp_object['Attribute']
        )
        self._assert_multiple_equal(
            url_object.id, object_ref, f"url--{misp_object['uuid']}"
        )
        self.assertEqual(url_object.type, 'url')
        self.assertEqual(url_object.value, url)
        extension = self._misp_extension(url_object)
        self.assertEqual(extension['domain'], domain)
        self.assertEqual(extension['host'], host)
        self.assertEqual(extension['misp_ip'], ip)
        self.assertEqual(extension['port'], port)

    def _check_user_account_observable_object(self, misp_object, user_account, object_ref):
        (username, userid, display_name, passwd, group1, group2, groupid, home,
         user_avatar, account_type, plc) = misp_object['Attribute']
        self._assert_multiple_equal(
            user_account.id, object_ref, f"user-account--{misp_object['uuid']}"
        )
        self.assertEqual(user_account.type, 'user-account')
        self.assertEqual(user_account.user_id, userid['value'])
        self.assertEqual(user_account.credential, passwd['value'])
        self.assertEqual(user_account.account_login, username['value'])
        self.assertEqual(user_account.account_type, account_type['value'])
        self.assertEqual(user_account.display_name, display_name['value'])
        extension = user_account.extensions['unix-account-ext']
        self.assertEqual(extension.gid, int(groupid['value']))
        self.assertEqual(extension.groups, [group1['value'], group2['value']])
        self.assertEqual(extension.home_dir, home['value'])
        password_last_changed = plc['value']
        if not isinstance(password_last_changed, datetime):
            password_last_changed = self._datetime_from_str(password_last_changed)
        self.assertEqual(
            user_account.credential_last_changed.timestamp(),
            password_last_changed.timestamp()
        )
        self.assertEqual(self._misp_extension(user_account)['user_avatar']['value'], user_avatar['value'])
        data = user_avatar['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(self._misp_extension(user_account)['user_avatar']['data'], data)

    def _check_x509_observable_object(self, misp_object, x509, object_ref):
        (issuer, pem, pia, pie, pim, srlnmbr, signalg, subject, vnb, vna, version,
         md5, sha1) = (attribute['value'] for attribute in misp_object['Attribute'])
        self._assert_multiple_equal(
            x509.id, object_ref, f"x509-certificate--{misp_object['uuid']}"
        )
        self.assertEqual(x509.type, 'x509-certificate')
        hashes = x509.hashes
        self.assertEqual(hashes['MD5'], md5)
        self.assertEqual(hashes['SHA-1'], sha1)
        self.assertEqual(x509.version, version)
        self.assertEqual(x509.serial_number, srlnmbr)
        self.assertEqual(x509.signature_algorithm, signalg)
        self.assertEqual(x509.issuer, issuer)
        if not isinstance(vnb, datetime):
            vnb = self._datetime_from_str(vnb)
        self.assertEqual(x509.validity_not_before.timestamp(), vnb.timestamp())
        if not isinstance(vna, datetime):
            vna = self._datetime_from_str(vna)
        self.assertEqual(x509.validity_not_after.timestamp(), vna.timestamp())
        self.assertEqual(x509.subject, subject)
        self.assertEqual(x509.subject_public_key_algorithm, pia)
        self.assertEqual(x509.subject_public_key_modulus, pim)
        self.assertEqual(x509.subject_public_key_exponent, int(pie))
        self.assertEqual(self._misp_extension(x509)['pem'], pem)

    @staticmethod
    def _reorder_observable_objects(observables, ids):
        ordered_observables = []
        ordered_ids = []
        tmp_observable = [observables.pop(0)]
        tmp_id = [ids.pop(0)]
        for observable, _id in zip(observables, ids):
            if observable.type == 'observed-data':
                ordered_observables.append(tmp_observable)
                ordered_ids.append(tmp_id)
                tmp_observable = [observable]
                tmp_id = [_id]
            else:
                tmp_observable.append(observable)
                tmp_id.append(_id)
        ordered_observables.append(tmp_observable)
        ordered_ids.append(tmp_id)
        return ordered_observables, ordered_ids

    def _run_indicators_from_objects_tests(self, event):
        self._add_object_ids_flag(event)
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_objects = self.parser._misp_event.objects
        n_objects = len(misp_objects)
        self.assertTrue(n_objects > 1)
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, *SDOs = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        relationships = SDOs[-n_objects:]
        brol = SDOs[:-n_objects]
        object_chunks = []
        ref_chunks = []
        indicator_indexes = (i for i, obj in enumerate(brol) if obj['type'] == 'indicator')
        index = 0
        for indicator_index in indicator_indexes:
            object_chunks.append(brol[index:indicator_index + 1])
            ref_chunks.append(object_refs[index:indicator_index + 1])
            index = indicator_index + 1
        for data_layer, chunk, object_ref, relationship in zip(misp_objects, object_chunks, ref_chunks, relationships):
            observed_data, *_, indicator = chunk
            od_ref, *_, indicator_ref = object_ref
            self._check_object_indicator_features(indicator, data_layer, identity_id, indicator_ref)
            self._check_pattern_features(indicator)
            self._check_object_observable_features(observed_data, data_layer, identity_id, od_ref)
            self.assertEqual(relationship.relationship_type, 'based-on')
            self.assertEqual(relationship.source_ref, indicator_ref)
            self.assertEqual(relationship.target_ref, od_ref)
        return misp_objects, object_chunks, ref_chunks, relationships

    def _run_indicator_from_objects_tests(self, event):
        self._add_object_ids_flag(event)
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_objects = self.parser._misp_event.objects
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, observed_data, observable, indicator, relationship = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        od_ref, observable_ref, indicator_ref, relationship_ref = object_refs
        self._check_object_observable_features(
            observed_data, misp_objects[0], identity_id, od_ref
        )
        self.assertEqual(len(observed_data.object_refs), 1)
        self._assert_multiple_equal(
            observed_data.object_refs[0], observable.id, observable_ref,
            f"file--{misp_objects[0]['uuid']}"
        )
        self._check_object_indicator_features(
            indicator, misp_objects[0], identity_id, indicator_ref
        )
        self._check_pattern_features(indicator)
        self.assertEqual(relationship.id, relationship_ref)
        self.assertEqual(relationship.relationship_type, 'based-on')
        self.assertEqual(relationship.source_ref, indicator_ref)
        self.assertEqual(relationship.target_ref, od_ref)
        return misp_objects, observable, indicator.pattern

    def _run_indicator_from_object_tests(self, event):
        self._add_object_ids_flag(event)
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, observed_data, *observables, indicator, relationship = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        od_ref, *observable_refs, indicator_ref, relationship_ref = object_refs
        self._check_object_observable_features(
            observed_data, misp_object, identity_id, od_ref
        )
        self.assertEqual(observable_refs, observed_data.object_refs)
        self._check_object_indicator_features(
            indicator, misp_object, identity_id, indicator_ref
        )
        self._check_pattern_features(indicator)
        self.assertEqual(relationship.id, relationship_ref)
        self.assertEqual(relationship.relationship_type, 'based-on')
        self.assertEqual(relationship.source_ref, indicator_ref)
        self.assertEqual(relationship.target_ref, od_ref)
        return misp_object, observables, observable_refs, indicator.pattern

    def _run_observables_from_objects_tests(self, event):
        self._remove_object_ids_flags(event)
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_objects = self.parser._misp_event.objects
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, *observables = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        ids = self._check_grouping_features(grouping, identity_id)
        observables, ids = self._reorder_observable_objects(observables, ids)
        for observable, misp_object, observable_id in zip(observables, misp_objects, ids):
            observed_data, _ = observable
            od_id, *observable_ids = observable_id
            self._check_object_observable_features(
                observed_data, misp_object, identity_id, od_id
            )
            self.assertEqual(observable_ids, observed_data.object_refs)
        return misp_objects, observables, ids

    def _run_observable_from_objects_tests(self, event):
        self._remove_object_ids_flags(event)
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_objects = self.parser._misp_event.objects
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, observed_data, observable = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        observed_data_id, object_ref = self._check_grouping_features(
            grouping, identity_id
        )
        self.assertEqual(len(observed_data.object_refs), 1)
        self._assert_multiple_equal(
            observed_data.object_refs[0], object_ref, observable.id,
            f"file--{misp_objects[0]['uuid']}"
        )
        self._check_object_observable_features(
            observed_data, misp_objects[0], identity_id, observed_data_id
        )
        return misp_objects, observable

    def _run_observable_from_object_tests(self, event):
        self._remove_object_ids_flags(event)
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, observed_data, *observables = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        observed_data_id, *object_refs = self._check_grouping_features(
            grouping, identity_id
        )
        self.assertEqual(object_refs, observed_data.object_refs)
        self._check_object_observable_features(
            observed_data, misp_object, identity_id, observed_data_id
        )
        return misp_object, observables, object_refs

    def _test_embedded_indicator_object_galaxy(self, event):
        self._add_object_ids_flag(event)
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        tool_galaxy, event_coa_galaxy, event_custom_galaxy = self.parser._misp_event.galaxies
        stix_objects = self._check_bundle_features(13)
        self._check_spec_versions(stix_objects)
        (identity, grouping, malware, coa, custom, observed_data,
         autonomous_system, indicator, tool, *relationships) = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        (malware_ref, coa_ref, custom_ref, observed_data_ref, as_ref, indicator_ref,
         tool_ref, mr_ref, coar_ref, customr_ref, indr_ref) = object_refs
        (malware_relationship, coa_relationship, custom_relationship,
         indicator_relationship) = relationships
        malware_galaxy = misp_object['Attribute'][0]['Galaxy'][0]
        coa_galaxy = misp_object['Attribute'][1]['Galaxy'][0]
        custom_galaxy = misp_object['Attribute'][2]['Galaxy'][0]
        self._assert_multiple_equal(
            malware.id, malware_ref,
            f"malware--{malware_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self._assert_multiple_equal(
            coa.id, coa_ref,
            f"course-of-action--{event_coa_galaxy['GalaxyCluster'][0]['uuid']}",
            f"course-of-action--{coa_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self._assert_multiple_equal(
            custom.id, custom_ref,
            f"misp-galaxy-cluster--{event_custom_galaxy['GalaxyCluster'][0]['uuid']}",
            f"misp-galaxy-cluster--{custom_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self._assert_multiple_equal(
            observed_data.id, observed_data_ref,
            f"observed-data--{misp_object['uuid']}"
        )
        self._assert_multiple_equal(
            autonomous_system.id, as_ref,
            f"autonomous-system--{misp_object['uuid']}"
        )
        self._assert_multiple_equal(
            indicator.id, indicator_ref,
            f"indicator--{misp_object['uuid']}"
        )
        self._assert_multiple_equal(
            tool.id, tool_ref,
            f"tool--{tool_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self.assertEqual(malware_relationship.id, mr_ref)
        self.assertEqual(coa_relationship.id, coar_ref)
        self.assertEqual(custom_relationship.id, customr_ref)
        self.assertEqual(indicator_relationship.id, indr_ref)
        timestamp = misp_object['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self._check_relationship_features(
            malware_relationship, observed_data_ref, malware_ref, 'related-to', timestamp
        )
        self._check_relationship_features(
            coa_relationship, observed_data_ref, coa_ref, 'related-to', timestamp
        )
        self._check_relationship_features(
            custom_relationship, observed_data_ref, custom_ref, 'related-to', timestamp
        )
        self._check_relationship_features(
            indicator_relationship, indicator_ref, observed_data_ref, 'based-on', timestamp
        )

    def _test_embedded_non_indicator_object_galaxy(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        coa_object, vulnerability_object = self.parser._misp_event.objects
        event_coa_galaxy, tool_galaxy = self.parser._misp_event.galaxies
        stix_objects = self._check_bundle_features(12)
        self._check_spec_versions(stix_objects)
        identity, grouping, ap, g_coa, o_coa, malware, vulnerability, tool, *relationships = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        ap_ref, g_coa_ref, o_coa_ref, malware_ref, vulnerability_ref, tool_ref, *relationship_refs = object_refs
        ap_galaxy = coa_object['Attribute'][0]['Galaxy'][0]
        coa_coa_galaxy = coa_object['Attribute'][1]['Galaxy'][0]
        malware_galaxy = vulnerability_object['Attribute'][0]['Galaxy'][0]
        vulnerability_coa_galaxy = vulnerability_object['Attribute'][1]['Galaxy'][0]
        self._assert_multiple_equal(
            ap.id, ap_ref, f"attack-pattern--{ap_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self._assert_multiple_equal(
            g_coa.id, g_coa_ref,
            f"course-of-action--{event_coa_galaxy['GalaxyCluster'][0]['uuid']}",
            f"course-of-action--{coa_coa_galaxy['GalaxyCluster'][0]['uuid']}",
            f"course-of-action--{vulnerability_coa_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self._assert_multiple_equal(
            o_coa.id, o_coa_ref, f"course-of-action--{coa_object['uuid']}"
        )
        self._assert_multiple_equal(
            malware.id, malware_ref, f"malware--{malware_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self._assert_multiple_equal(
            vulnerability.id, vulnerability_ref,
            f"vulnerability--{vulnerability_object['uuid']}"
        )
        self._assert_multiple_equal(
            tool.id, tool_ref, f"tool--{tool_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        relationship1, relationship2, relationship3, relationship4 = relationships
        r_ref1, r_ref2, r_ref3, r_ref4 = relationship_refs
        self.assertEqual(relationship1.id, r_ref1)
        self.assertEqual(relationship2.id, r_ref2)
        self.assertEqual(relationship3.id, r_ref3)
        self.assertEqual(relationship4.id, r_ref4)
        coa_timestamp = coa_object['timestamp']
        if not isinstance(coa_timestamp, datetime):
            coa_timestamp = self._datetime_from_timestamp(coa_timestamp)
        self._check_relationship_features(relationship1, o_coa_ref, ap_ref, 'mitigates', coa_timestamp)
        self._check_relationship_features(relationship2, o_coa_ref, g_coa_ref, 'related-to', coa_timestamp)
        vulnerability_timestamp = vulnerability_object['timestamp']
        if not isinstance(vulnerability_timestamp, datetime):
            vulnerability_timestamp = self._datetime_from_timestamp(vulnerability_timestamp)
        self._check_relationship_features(relationship3, vulnerability_ref, malware_ref, 'related-to', vulnerability_timestamp)
        self._check_relationship_features(relationship4, vulnerability_ref, g_coa_ref, 'related-to', vulnerability_timestamp)

    def _test_embedded_object_galaxy_with_multiple_clusters(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        stix_objects = self._check_bundle_features(8)
        self._check_spec_versions(stix_objects)
        identity, grouping, malware1, malware2, observed_data, autonomous_system, relationship1, relationship2 = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        malware1_ref, malware2_ref, observed_data_ref, as_ref, relationship1_ref, relationship2_ref = object_refs
        malware_galaxy1 = misp_object['Attribute'][0]['Galaxy'][0]
        malware_galaxy2 = misp_object['Attribute'][1]['Galaxy'][0]
        self._assert_multiple_equal(
            malware1.id, malware1_ref,
            f"malware--{malware_galaxy1['GalaxyCluster'][0]['uuid']}"
        )
        self._assert_multiple_equal(
            malware2.id, malware2_ref,
            f"malware--{malware_galaxy2['GalaxyCluster'][0]['uuid']}"
        )
        self._assert_multiple_equal(
            observed_data.id, observed_data_ref,
            f"observed-data--{misp_object['uuid']}"
        )
        self._assert_multiple_equal(
            autonomous_system.id, as_ref,
            f"autonomous-system--{misp_object['uuid']}"
        )
        self.assertEqual(relationship1.id, relationship1_ref)
        self.assertEqual(relationship2.id, relationship2_ref)
        object_timestamp = misp_object['timestamp']
        if not isinstance(object_timestamp, datetime):
            object_timestamp = self._datetime_from_timestamp(object_timestamp)
        self._check_relationship_features(relationship1, observed_data_ref, malware1_ref, 'related-to', object_timestamp)
        self._check_relationship_features(relationship2, observed_data_ref, malware2_ref, 'related-to', object_timestamp)

    def _test_embedded_observable_object_galaxy(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        tool_galaxy = self.parser._misp_event.galaxies[0]
        stix_objects = self._check_bundle_features(7)
        self._check_spec_versions(stix_objects)
        identity, grouping, malware, observed_data, autonomous_system, tool, relationship = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        malware_ref, observed_data_ref, as_ref, tool_ref, relationship_ref = object_refs
        malware_galaxy = misp_object['Attribute'][0]['Galaxy'][0]
        self._assert_multiple_equal(
            malware.id, malware_ref,
            f"malware--{malware_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self._assert_multiple_equal(
            observed_data.id, observed_data_ref,
            f"observed-data--{misp_object['uuid']}"
        )
        self._assert_multiple_equal(
            autonomous_system.id, as_ref,
            f"autonomous-system--{misp_object['uuid']}"
        )
        self._assert_multiple_equal(
            tool.id, tool_ref,
            f"tool--{tool_galaxy['GalaxyCluster'][0]['uuid']}"
        )
        self.assertEqual(relationship.id, relationship_ref)
        timestamp = misp_object['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self._check_relationship_features(
            relationship, observed_data_ref, malware_ref, 'related-to', timestamp
        )

    def _test_event_with_annotation_object(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        annotation, domain_ip = self.parser._misp_event.objects
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, observed_data, _, _, indicator, note, _ = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        od_ref, _, _, indicator_ref, note_ref, _ = self._check_grouping_features(grouping, identity_id)
        self._check_object_indicator_features(indicator, domain_ip, identity_id, indicator_ref)
        self._check_object_observable_features(observed_data, domain_ip, identity_id, od_ref)
        text, annotation_type, attachment = annotation.attributes
        self.assertEqual(note.type, 'note')
        self._assert_multiple_equal(note.id, note_ref, f"note--{annotation.uuid}")
        timestamp = annotation['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self.assertEqual(note.created, timestamp)
        self.assertEqual(note.modified, timestamp)
        self.assertEqual(note.labels[0], f'misp:name="{annotation.name}"')
        self.assertEqual(note.labels[1], f'misp:meta-category="{annotation["meta-category"]}"')
        self.assertEqual(note.content, text.value)
        self.assertEqual(set(note.object_refs), {indicator.id, observed_data.id})
        extension = self._misp_extension(note)
        self.assertEqual(extension['type'], annotation_type.value)
        self.assertEqual(extension['attachment']['value'], attachment.value)
        data = attachment.data
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(extension['attachment']['data'], data)

    def _test_event_with_annotation_object_without_text(self, event):
        self.parser.parse_misp_event(event)
        annotation, domain_ip = self.parser._misp_event.objects
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        (identity, grouping, observed_data, _, _, indicator,
         custom, *relationships) = stix_objects
        self.assertEqual(
            custom.id, f"misp-object--{annotation.uuid}"
        )
        self.assertFalse(any(o.type == 'note' for o in stix_objects))

    def _test_event_with_annotation_object_falling_back(self, event):
        # An annotation the export fails to build goes out as the custom
        # object, with an Error, and the rest of the event goes out with it
        with patch.object(
                self.parser, '_parse_annotation_object',
                side_effect=RuntimeError('annotation')):
            self.parser.parse_misp_event(event)
        annotation, _ = self.parser._misp_event.objects
        self.assertEqual(len(self._object_errors(annotation)), 1)
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        _, _, _, _, _, indicator, custom, *_ = stix_objects
        self.assertEqual(indicator.type, 'indicator')
        self.assertEqual(custom.id, f"misp-object--{annotation.uuid}")
        self.assertFalse(
            any(stix_object.type == 'note' for stix_object in stix_objects)
        )

    def _test_event_with_android_app_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_android_app_observable_object(misp_object, observables[0], object_refs[0])
        name, certificate, domain = (attribute['value'] for attribute in misp_object['Attribute'])
        name_pattern, cert_pattern, domain_pattern = pattern[1:-1].split(' AND ')
        self.assertEqual(name_pattern, f"software:name = '{name}'")
        self.assertEqual(cert_pattern, f"software:extensions.'{MISP_PROPERTY_EXTENSION_ID}'.certificate = '{certificate}'")
        self.assertEqual(domain_pattern, f"software:extensions.'{MISP_PROPERTY_EXTENSION_ID}'.domain = '{domain}'")

    def _test_event_with_android_app_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_android_app_observable_object(misp_object, observables[0], object_refs[0])

    def _test_event_with_asn_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self.assertEqual(len(observables), len(object_refs), 1)
        self._check_asn_observable_object(misp_object, observables[0], object_refs[0])
        asn = misp_object['Attribute'][0]
        asn_pattern = pattern[1:-1]
        self.assertEqual(asn_pattern, f"autonomous-system:number = '{asn['value']}'")

    def _test_event_with_asn_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self.assertEqual(len(observables), len(object_refs), 1)
        self._check_asn_observable_object(misp_object, observables[0], object_refs[0])

    def _test_event_with_attack_pattern_object(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, attack_pattern = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_ref = self._check_grouping_features(grouping, identity_id)[0]
        self._assert_multiple_equal(
            attack_pattern.id, grouping['object_refs'][0],
            object_ref, f"attack-pattern--{misp_object['uuid']}"
        )
        self._check_attack_pattern_object(attack_pattern, misp_object, identity_id)

    def _test_event_with_course_of_action_object(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, course_of_action = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_ref = self._check_grouping_features(grouping, identity_id)[0]
        self._assert_multiple_equal(
            course_of_action.id, grouping['object_refs'][0],
            object_ref, f"course-of-action--{misp_object['uuid']}"
        )
        self._check_course_of_action_object(course_of_action, misp_object, identity_id)

    def _test_event_with_cpe_asset_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self.assertEqual(len(observables), len(object_refs), 1)
        self._check_cpe_asset_observable_object(misp_object, observables[0], object_refs[0])
        cpe = misp_object['Attribute'][0]
        cpe_pattern = pattern[1:-1]
        self.assertEqual(cpe_pattern, f"software:cpe = '{cpe['value']}'")

    def _test_event_with_cpe_asset_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self.assertEqual(len(observables), len(object_refs), 1)
        self._check_cpe_asset_observable_object(misp_object, observables[0], object_refs[0])

    def _test_event_with_credential_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self.assertEqual(len(observables), len(object_refs), 1)
        self._check_credential_observable_object(misp_object, observables[0], object_refs[0])
        text = misp_object['Attribute'][0]
        text_pattern = pattern[1:-1]
        self.assertEqual(
            text_pattern,
            f"user-account:extensions.'{MISP_PROPERTY_EXTENSION_ID}'.text = '{text['value']}'"
        )

    def _test_event_with_credential_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self.assertEqual(len(observables), len(object_refs), 1)
        self._check_credential_observable_object(misp_object, observables[0], object_refs[0])

    def _test_event_with_custom_object(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_objects = self.parser._misp_event.objects
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, *custom_objects = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_refs = self._check_grouping_features(grouping, identity_id)
        for misp_object, custom_object, object_ref in zip(misp_objects, custom_objects, object_refs):
            self._run_custom_object_tests(misp_object, custom_object, object_ref, identity_id)

    def _test_event_with_custom_objects_with_first_and_last_seen(self, event):
        self._test_event_with_custom_object(event)
        bank_account, btc_wallet, _ = self.parser.stix_objects[2:]
        # Carried where the custom properties lost them
        for field in ('first_seen', 'last_seen'):
            self.assertIn(field, bank_account)
        self.assertEqual(
            bank_account.attributes[0]['first_seen'], '2020-10-25T16:22:00Z'
        )
        self.assertEqual(
            btc_wallet.attributes[1]['last_seen'], '2020-10-26T16:22:00Z'
        )

    def _test_event_with_non_conforming_object_relations(self, event):
        self._remove_object_ids_flags(event)
        self.parser.parse_misp_event(event)
        sigma_object, suricata_object, url_object = self.parser._misp_event.objects
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        _, _, sigma_indicator, suricata_indicator, _, url = stix_objects
        for indicator, misp_object in zip(
                (sigma_indicator, suricata_indicator),
                (sigma_object, suricata_object)):
            weird_attribute, odd_attribute = misp_object['Attribute'][-2:]
            extension = self._misp_extension(indicator)
            self.assertEqual(
                extension['weird_relation'], weird_attribute['value']
            )
            self.assertNotIn('weird-relation', extension)
            self.assertEqual(
                extension['odd_case_relation'], odd_attribute['value']
            )
            self._check_extension_property_names(indicator)
        weird_attribute, odd_attribute = url_object['Attribute'][-2:]
        extension = self._misp_extension(url)
        self.assertEqual(extension['weird_relation'], weird_attribute['value'])
        self.assertNotIn('weird-relation', extension)
        self.assertEqual(extension['odd_case_relation'], odd_attribute['value'])
        self._check_extension_property_names(url)

    # Two relations of one object landing on one Extension Property Name,
    # through the escape (a url `ip` and a real `misp-ip`) or through the
    # fold (`domain` and `Domain`): the last value wins, and the value it
    # replaces is reported lost

    def _test_event_with_extension_property_name_collision(self):
        for attribute_type, relation, name, value in (
                ('ip-dst', 'misp-ip', 'misp_ip', '5.6.7.8'),
                ('domain', 'Domain', 'domain', 'misp-project.org')):
            with self.subTest(relation=relation):
                event = get_event_with_url_object()
                misp_object = self._spell_object_relations(
                    event, 'url', {}, (attribute_type, relation, value)
                )
                self.parser = self._export_event(MISPtoSTIX21Parser, event)
                self.assertEqual(self.parser.errors, {})
                self.assertEqual(
                    self.parser.warnings[event['Event']['uuid']],
                    [
                        f"MISP object url (uuid: {misp_object['uuid']}): "
                        f'relation "{relation}" is written as "{name}" in the '
                        'MISP property extension, already set by another '
                        'value of the same object, the last value wins.'
                    ]
                )
                url, = (
                    stix_object for stix_object in self.parser.stix_objects
                    if stix_object.type == 'url'
                )
                self.assertEqual(self._misp_extension(url)[name], value)

    def _test_event_with_fixed_field_name_collision(self):
        # A relation folding to the name of a fixed MISP field the object
        # writes too: the field's value wins, and the other one is reported
        event = get_event_with_file_object()
        misp_object = self._spell_object_relations(
            event, 'file', {}, ('attachment', 'Attachment', 'other')
        )
        attachment = next(
            attribute['value'] for attribute in misp_object['Attribute']
            if attribute['object_relation'] == 'attachment'
        )
        self.parser = self._export_event(MISPtoSTIX21Parser, event)
        self.assertEqual(self.parser.errors, {})
        self.assertEqual(
            self.parser.warnings[event['Event']['uuid']],
            [
                f"MISP object file (uuid: {misp_object['uuid']}): relation "
                '"attachment" is written as "attachment" in the MISP property '
                'extension, already set by another value of the same object, '
                'the last value wins.'
            ]
        )
        _file, = (
            stix_object for stix_object in self.parser.stix_objects
            if stix_object.type == 'file'
        )
        self.assertEqual(self._misp_extension(_file)['attachment'], attachment)

    # The values of a MISP object nested in a STIX structure go in the
    # Nested Room standing for its part, in the MISP property extension of
    # the STIX object holding it, and the part holds STIX properties only

    def _exported_object(self, event, stix_type):
        # The one STIX object of the given type the event exports to, as the
        # bundle writes it
        self.parser = self._export_event(MISPtoSTIX21Parser, event)
        self.assertEqual(self.parser.errors, {})
        stix_object, = (
            stix_object for stix_object in self.parser.stix_objects
            if stix_object.type == stix_type
        )
        return json.loads(stix_object.serialize())

    def _event_with_pe_leaving_no_value(self):
        # A file and its pe, the pe holding only the values its STIX
        # extension takes
        event = get_event_with_file_and_pe_objects()
        pe_object = self._spell_object_relations(event, 'pe', {})
        pe_object['Attribute'] = [
            attribute for attribute in pe_object['Attribute']
            if attribute['object_relation'] in (
                'type', 'entrypoint-address', 'number-sections', 'imphash'
            )
        ]
        return event

    def _test_event_with_sparse_nested_rooms(self):
        # A list room is keyed by the position of the STIX item, and holds
        # only the items with values: the section holding none has no key,
        # before an item holding values as after one
        event = get_event_with_file_and_pe_objects()
        pe_object = self._spell_object_relations(event, 'pe', {})
        section_uuid = 'b7f0f5a2-3d1e-4c6b-9a8f-2e4d6c8a0b13'
        # A new list: the fixture shares its references with every other
        pe_object['ObjectReference'] = [
            *pe_object['ObjectReference'],
            {
                'uuid': 'c1d2e3f4-5a6b-4c7d-8e9f-0a1b2c3d4e5f',
                'object_uuid': pe_object['uuid'],
                'referenced_uuid': section_uuid,
                'relationship_type': 'includes',
                'Object': {
                    'uuid': section_uuid, 'name': 'pe-section',
                    'meta-category': 'file'
                }
            }
        ]
        event['Event']['Object'].append(
            {
                'name': 'pe-section', 'meta-category': 'file',
                'uuid': section_uuid, 'timestamp': pe_object['timestamp'],
                'Attribute': [
                    {
                        'uuid': 'd4c3b2a1-6f5e-4d7c-9b8a-1f2e3d4c5b6a',
                        'type': 'text', 'object_relation': 'name',
                        'value': '.text'
                    },
                    {
                        'uuid': 'e5d4c3b2-7a6f-4e8d-8c9b-2a3b4c5d6e7f',
                        'type': 'text', 'object_relation': 'text',
                        'value': 'Code section'
                    }
                ]
            }
        )
        _file = self._exported_object(event, 'file')
        self.assertEqual(
            [
                section['name'] for section
                in _file['extensions']['windows-pebinary-ext']['sections']
            ],
            ['.rsrc', '.text']
        )
        self.assertEqual(
            self._misp_extension(_file)['windows_pebinary_ext']['sections'],
            {'1': {'text': 'Code section'}}
        )
        event = get_event_with_registry_key_and_values_objects()
        self._spell_object_relations(
            event, 'registry-key-value', {},
            ('text', 'benign', 'Known to be legitimate')
        )
        registry_key = self._exported_object(event, 'windows-registry-key')
        self.assertEqual(len(registry_key['values']), 2)
        self.assertEqual(
            self._misp_extension(registry_key)['values'],
            {'0': {'benign': 'Known to be legitimate'}}
        )

    def _test_event_with_nested_room_lists_holding_nothing(self):
        # A list room with no item holding values is left out
        event = get_event_with_file_and_pe_objects()
        _file = self._exported_object(event, 'file')
        self.assertEqual(
            len(_file['extensions']['windows-pebinary-ext']['sections']), 1
        )
        room = self._misp_extension(_file)['windows_pebinary_ext']
        self.assertEqual(room['lang_id'], '080904B0')
        self.assertNotIn('sections', room)
        event = get_event_with_registry_key_and_values_objects()
        registry_key = self._exported_object(event, 'windows-registry-key')
        self.assertEqual(len(registry_key['values']), 2)
        self.assertEqual(
            self._misp_extension(registry_key),
            {'extension_type': 'property-extension', 'hive': 'hklm'}
        )

    def _test_event_with_pe_room_holding_nothing(self):
        # A PE and its section leaving no value over leave no room: the file
        # carries its own values alone, and no MISP property extension when
        # it has none
        for file_values in (True, False):
            with self.subTest(file_values=file_values):
                event = self._event_with_pe_leaving_no_value()
                file_object = self._spell_object_relations(event, 'file', {})
                if not file_values:
                    file_object['Attribute'] = [
                        attribute for attribute in file_object['Attribute']
                        if attribute['object_relation'] != 'entropy'
                    ]
                _file = self._exported_object(event, 'file')
                self.assertEqual(
                    _file['extensions']['windows-pebinary-ext']['imphash'],
                    '23ea835ab4b9017c74dfb023d2301c99'
                )
                if not file_values:
                    self.assertNotIn(
                        MISP_PROPERTY_EXTENSION_ID, _file['extensions']
                    )
                    continue
                self.assertEqual(
                    self._misp_extension(_file),
                    {'extension_type': 'property-extension', 'entropy': '1.234'}
                )

    def _test_event_with_pe_room_holding_sections_only(self):
        # A section's values go in the room even when the PE leaves none
        # over: the PE extension and its sections hold STIX properties only,
        # so a section's value costs the PE nothing
        event = self._event_with_pe_leaving_no_value()
        self._spell_object_relations(
            event, 'pe-section', {}, ('text', 'text', 'Resources')
        )
        _file = self._exported_object(event, 'file')
        self.assertEqual(
            _file['extensions']['windows-pebinary-ext']['sections'][0]['name'],
            '.rsrc'
        )
        self.assertEqual(
            self._misp_extension(_file)['windows_pebinary_ext'],
            {'sections': {'0': {'text': 'Resources'}}}
        )

    def _test_event_with_registry_value_holding_misp_values_only(self):
        # The registry value keeps its STIX item, empty, so its room keeps
        # its position
        event = get_event_with_registry_key_and_values_objects()
        event['Event']['Object'][2]['Attribute'] = [
            {
                'type': 'text', 'object_relation': 'benign',
                'value': 'Known to be legitimate'
            }
        ]
        registry_key = self._exported_object(event, 'windows-registry-key')
        self.assertEqual(
            registry_key['values'],
            [{'name': 'Foo', 'data': 'qwerty', 'data_type': 'REG_SZ'}, {}]
        )
        self.assertEqual(
            self._misp_extension(registry_key)['values'],
            {'1': {'benign': 'Known to be legitimate'}}
        )

    def _test_event_with_registry_key_object_second_data(self):
        # A registry key object's values are its own, its value relations
        # included: a second data goes at the top level of its extension,
        # not in a room of the STIX value its first one fills
        event = get_event_with_registry_key_object()
        self._spell_object_relations(
            event, 'registry-key', {}, ('text', 'data', 'Second data')
        )
        registry_key = self._exported_object(event, 'windows-registry-key')
        self.assertEqual(
            registry_key['values'],
            [
                {
                    'name': 'RegistryName', 'data': '%DATA%\\qwertyuiop',
                    'data_type': 'REG_SZ'
                }
            ]
        )
        self.assertEqual(
            self._misp_extension(registry_key),
            {
                'extension_type': 'property-extension', 'hive': 'hklm',
                'data': 'Second data'
            }
        )

    def _test_event_with_nested_room_name_collision(self):
        # Two relations of a nested MISP object landing on one name of its
        # room: the message names that object, not the one whose STIX object
        # holds the room
        for fixture, name, stix_type, extra, path in (
                (get_event_with_file_and_pe_objects, 'pe', 'file',
                 [('text', 'Company_Name', 'Other')],
                 ('windows_pebinary_ext',)),
                (get_event_with_file_and_pe_objects, 'pe-section', 'file',
                 [('text', 'text', 'Code'), ('text', 'Text', 'Other')],
                 ('windows_pebinary_ext', 'sections', '0')),
                (get_event_with_registry_key_and_values_objects,
                 'registry-key-value', 'windows-registry-key',
                 [('text', 'benign', 'Known'), ('text', 'Benign', 'Other')],
                 ('values', '0'))):
            with self.subTest(name=name):
                event = fixture()
                misp_object = self._spell_object_relations(
                    event, name, {}, *extra
                )
                stix_object = self._exported_object(event, stix_type)
                relation = extra[-1][1]
                self.assertEqual(
                    self.parser.warnings[event['Event']['uuid']],
                    [
                        f"MISP object {name} (uuid: {misp_object['uuid']}): "
                        f'relation "{relation}" is written as '
                        f'"{relation.lower()}" in the MISP property '
                        'extension, already set by another value of the same '
                        'object, the last value wins.'
                    ]
                )
                room = self._misp_extension(stix_object)
                for step in path:
                    room = room[step]
                self.assertEqual(room[relation.lower()], 'Other')

    def _test_event_with_malware_sample_invalid_md5(self):
        # A malware sample with no valid MD5 to split keeps its value whole,
        # under its fixed MISP field name
        event = spell_non_pattern_value(
            get_event_with_file_object_with_artifact(), 'file',
            'malware-sample', 'oui|not an md5'
        )
        misp_object = event['Event']['Object'][0]
        self.parser = self._export_event(MISPtoSTIX21Parser, event)
        self.assertEqual(
            self.parser.errors[event['Event']['uuid']],
            [
                f"Error with the file object (uuid: {misp_object['uuid']}): "
                'Invalid MD5 value.'
            ]
        )
        artifact, = (
            stix_object for stix_object in self.parser.stix_objects
            if stix_object.type == 'artifact'
        )
        self.assertNotIn('hashes', artifact)
        self.assertEqual(
            self._misp_extension(artifact),
            {
                'extension_type': 'property-extension',
                'malware_sample': 'oui|not an md5'
            }
        )

    def _test_event_with_objects_left_without_attributes(self):
        # pymisp drops the attributes failing its validation. An object left
        # with none has nothing for a `misp-object` to carry, whichever route
        # leads there: a template no route maps, a mapped route failing, a
        # section no pe takes
        from .test_events import _BASE_EVENT
        event = deepcopy(_BASE_EVENT)
        event['Event']['Object'] = [
            {
                'name': name, 'meta-category': 'misc', 'uuid': object_uuid,
                'timestamp': '1603642920',
                'Attribute': [
                    {
                        'uuid': attribute_uuid, 'type': attribute_type,
                        'object_relation': attribute_type, 'value': value
                    }
                ]
            } for name, object_uuid, attribute_uuid, attribute_type, value in (
                ('unmapped-template', '3f2f0c5e-4a5e-4b8e-9c3e-0d6c7e1a2b01',
                 '3f2f0c5e-4a5e-4b8e-9c3e-0d6c7e1a2b02', 'ip-src',
                 '"1.2.3.4"'),
                ('network-connection', '3f2f0c5e-4a5e-4b8e-9c3e-0d6c7e1a2b03',
                 '3f2f0c5e-4a5e-4b8e-9c3e-0d6c7e1a2b04', 'ip-dst',
                 "'5.6.7.8'"),
                ('pe-section', '3f2f0c5e-4a5e-4b8e-9c3e-0d6c7e1a2b05',
                 '3f2f0c5e-4a5e-4b8e-9c3e-0d6c7e1a2b06', 'md5',
                 'not an md5')
            )
        ]
        self.parser = self._export_event(MISPtoSTIX21Parser, event)
        self.assertNotIn(
            'misp-object',
            [stix_object.type for stix_object in self.parser.stix_objects]
        )
        for misp_object in event['Event']['Object']:
            with self.subTest(name=misp_object['name']):
                self.assertIn(
                    f"The {misp_object['name']} object (uuid: "
                    f"{misp_object['uuid']}) holds no attribute: a "
                    'misp-object needs one, so the object is not exported.',
                    self._object_errors(misp_object)
                )

    # An Indicator compares a MISP value where the observable holds it: in
    # the MISP property extension, behind its id

    def _object_indicator_pattern(self, event, misp_object):
        # The pattern of the Indicator the MISP object exports to
        self.parser = self._export_event(MISPtoSTIX21Parser, event)
        self.assertEqual(self.parser.errors, {})
        indicator, = (
            stix_object for stix_object in self.parser.stix_objects
            if stix_object.id == f"indicator--{misp_object['uuid']}"
        )
        return indicator.pattern

    def _test_event_with_misp_values_compared_through_a_list(self):
        # A value the observable holds in a list is compared through `[*]`:
        # how many values the observable holds decides, not how many the
        # pattern compares
        path = f"file:extensions.'{MISP_PROPERTY_EXTENSION_ID}'.text"
        for texts, pattern in (
                (('a', 'b', 'c'), f"[{path}[*] = 'a' AND {path}[*] = 'c']"),
                (('a', 'b'), f"[{path}[*] = 'a']"),
                (('a',), f"[{path} = 'a']")):
            with self.subTest(texts=texts):
                event = get_event_with_file_object()
                misp_object = self._spell_object_relations(
                    event, 'file', {}, *(('text', 'text', text) for text in texts)
                )
                for attribute in misp_object['Attribute']:
                    attribute['to_ids'] = attribute['value'] in ('a', 'c')
                self.assertEqual(
                    self._object_indicator_pattern(event, misp_object), pattern
                )

    def _test_event_with_misp_value_pattern_paths(self):
        # A reference step goes in front of the extension, the path to a
        # Nested Room behind its id, with the position of the part, and a
        # value with data is compared on its data, then on its value
        extension = f"extensions.'{MISP_PROPERTY_EXTENSION_ID}'"

        def flag(event, misp_object, relation):
            for each in event['Event']['Object']:
                for attribute in each['Attribute']:
                    attribute['to_ids'] = (
                        each is misp_object
                        and attribute['object_relation'] == relation
                    )

        with self.subTest(location='parent_ref'):
            event = get_event_with_process_object_v2()
            misp_object = event['Event']['Object'][0]
            flag(event, misp_object, 'parent-process-name')
            self.assertEqual(
                self._object_indicator_pattern(event, misp_object),
                f"[process:parent_ref.{extension}.process_name = "
                "'Friends_From_H']"
            )
        with self.subTest(location='section'):
            event = get_event_with_file_and_pe_objects()
            section = self._spell_object_relations(
                event, 'pe-section', {}, ('text', 'text', 'Resources')
            )
            flag(event, section, 'text')
            self.assertEqual(
                self._object_indicator_pattern(
                    event, event['Event']['Object'][0]
                ),
                f"[file:{extension}.windows_pebinary_ext.sections.'0'.text = "
                "'Resources']"
            )
        with self.subTest(location='section list value'):
            # A value the room item holds in a list is compared through
            # `[*]`, behind the item's key
            event = get_event_with_file_and_pe_objects()
            section = self._spell_object_relations(
                event, 'pe-section', {}, ('text', 'text', 'Resources'),
                ('text', 'text', 'Icons')
            )
            flag(event, section, 'text')
            path = f"file:{extension}.windows_pebinary_ext.sections.'0'.text"
            self.assertEqual(
                self._object_indicator_pattern(
                    event, event['Event']['Object'][0]
                ),
                f"[{path}[*] = 'Resources' AND {path}[*] = 'Icons']"
            )
        with self.subTest(location='registry value'):
            event = get_event_with_registry_key_and_values_objects()
            value_object = event['Event']['Object'][2]
            value_object['Attribute'].append(
                {'type': 'text', 'object_relation': 'benign', 'value': 'Known'}
            )
            flag(event, value_object, 'benign')
            self.assertEqual(
                self._object_indicator_pattern(
                    event, event['Event']['Object'][0]
                ),
                f"[windows-registry-key:{extension}.values.'1'.benign = "
                "'Known']"
            )
        with self.subTest(location='data'):
            event = get_event_with_account_objects_with_attachment()
            misp_object = event['Event']['Object'][0]
            avatar = next(
                attribute for attribute in misp_object['Attribute']
                if attribute['object_relation'] == 'user-avatar'
            )
            event['Event']['Object'] = [misp_object]
            flag(event, misp_object, 'user-avatar')
            path = f'user-account:{extension}.user_avatar'
            self.assertEqual(
                self._object_indicator_pattern(event, misp_object),
                "[user-account:account_type = 'facebook' AND "
                f"{path}.data = '{avatar['data']}' AND "
                f"{path}.value = '{avatar['value']}']"
            )
        with self.subTest(location='data in a list'):
            event = get_event_with_account_objects_with_attachment()
            misp_object = event['Event']['Object'][0]
            avatar = next(
                attribute for attribute in misp_object['Attribute']
                if attribute['object_relation'] == 'user-avatar'
            )
            misp_object['Attribute'].append(
                {
                    'type': 'attachment', 'object_relation': 'user-avatar',
                    'value': 'second.png', 'data': 'c2Vjb25k'
                }
            )
            event['Event']['Object'] = [misp_object]
            flag(event, misp_object, 'user-avatar')
            path = f'user-account:{extension}.user_avatar[*]'
            self.assertEqual(
                self._object_indicator_pattern(event, misp_object),
                "[user-account:account_type = 'facebook' AND "
                f"{path}.data = '{avatar['data']}' AND "
                f"{path}.value = '{avatar['value']}' AND "
                f"{path}.data = 'c2Vjb25k' AND {path}.value = 'second.png']"
            )

    def _test_event_with_directory_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_directory_observable_object(misp_object, observables[0], object_refs[0])
        path = misp_object['Attribute'][0]
        self.assertEqual(pattern, f"[directory:path = '{path['value']}']")

    def _test_event_with_directory_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_directory_observable_object(misp_object, observables[0], object_refs[0])

    def _test_event_with_registry_key_value_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_registry_key_value_observable_object(
            misp_object, observables[0], object_refs[0]
        )
        name = misp_object['Attribute'][0]
        self.assertEqual(
            pattern,
            f"[windows-registry-key:values[0].name = '{name['value']}']"
        )

    def _test_event_with_registry_key_value_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_registry_key_value_observable_object(
            misp_object, observables[0], object_refs[0]
        )

    def _test_event_with_registry_key_value_custom_observable_object(
            self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_registry_key_value_observable_object(
            misp_object, observables[0], object_refs[0]
        )
        # The registry key stands for the value alone: its values go in the
        # room of the key's one value, none at the top level
        custom = misp_object['Attribute'][-1]
        self.assertEqual(
            self._misp_extension(observables[0]),
            {
                'extension_type': 'property-extension',
                'values': {'0': {'benign': custom['value']}}
            }
        )
        self.assertNotIn('x_misp_benign', observables[0]['values'][0])

    def _test_event_with_domain_ip_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._check_domain_ip_observable_object(misp_object, observables, object_refs)
        _domain, _hostname, _ip, _ = (attribute['value'] for attribute in misp_object['Attribute'])
        domain_, hostname_, ip_ = pattern[1:-1].split(' AND ')
        self.assertEqual(domain_, f"domain-name:value = '{_domain}'")
        self.assertEqual(hostname_, f"domain-name:extensions.'{MISP_PROPERTY_EXTENSION_ID}'.hostname = '{_hostname}'")
        self.assertEqual(ip_, f"domain-name:resolves_to_refs[*].value = '{_ip}'")

    def _test_event_with_domain_ip_observable_object_custom(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._check_domain_ip_observable_object(misp_object, observables, object_refs)

    def _test_event_with_domain_ip_observable_object_standard(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        _domain1, _domain2, _ip1, _ip2 = misp_object['Attribute']
        ip1_, ip2_, domain1_, domain2_ = observables
        ip1_ref, ip2_ref, domain1_ref, domain2_ref = object_refs
        self._check_SCO(domain1_, _domain1, domain1_ref, 'domain-name')
        self.assertEqual(domain1_.resolves_to_refs, [ip1_ref, ip2_ref])
        self._check_SCO(domain2_, _domain2, domain2_ref, 'domain-name')
        self.assertEqual(domain2_.resolves_to_refs, [ip1_ref, ip2_ref])
        self._check_SCO(ip1_, _ip1, ip1_ref, 'ipv4-addr')
        self._check_SCO(ip2_, _ip2, ip2_ref, 'ipv4-addr')

    def _test_event_with_email_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._check_email_observable_object(misp_object, observables, object_refs)
        (_from, _, _to, _, _cc1, _, _cc2, _, _bcc, _, _, _, _attachment1,
         _attachment2, *_) = (attribute['value'] for attribute in misp_object['Attribute'])
        (to_, cc1_, cc2_, bcc_, from_, attachment1_, content1,
         attachment2_, content2) = pattern[1:-1].split(' AND ')
        self.assertEqual(from_, f"email-message:from_ref.value = '{_from}'")
        self.assertEqual(to_, f"email-message:to_refs[0].value = '{_to}'")
        self.assertEqual(cc1_, f"email-message:cc_refs[0].value = '{_cc1}'")
        self.assertEqual(cc2_, f"email-message:cc_refs[1].value = '{_cc2}'")
        self.assertEqual(bcc_, f"email-message:bcc_refs[0].value = '{_bcc}'")
        self.assertEqual(
            attachment1_,
            f"email-message:body_multipart[0].body_raw_ref.name = '{_attachment1}'"
        )
        self.assertEqual(
            content1,
            f"email-message:body_multipart[0].content_disposition = 'attachment'"
        )
        self.assertEqual(
            attachment2_,
            f"email-message:body_multipart[1].body_raw_ref.name = '{_attachment2}'"
        )
        self.assertEqual(
            content2,
            f"email-message:body_multipart[1].content_disposition = 'attachment'"
        )

    def _test_event_with_email_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._check_email_observable_object(misp_object, observables, object_refs)

    def _test_event_with_email_with_display_names_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._check_email_with_display_names_observable_object(
            misp_object, observables, object_refs
        )
        _from, _, _to, _, _cc, _, _bcc, _ = (
            attribute['value'] for attribute in misp_object['Attribute']
        )
        to_, cc_, bcc_, from_ = pattern[1:-1].split(' AND ')
        self.assertEqual(to_, f"email-message:to_refs[0].value = '{_to}'")
        self.assertEqual(cc_, f"email-message:cc_refs[0].value = '{_cc}'")
        self.assertEqual(bcc_, f"email-message:bcc_refs[0].value = '{_bcc}'")
        self.assertEqual(from_, f"email-message:from_ref.value = '{_from}'")

    def _test_event_with_email_with_display_names_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._check_email_with_display_names_observable_object(
            misp_object, observables, object_refs
        )

    def _test_event_with_employee_object(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, employee = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        employee_ref = self._check_grouping_features(grouping, identity_id)[0]
        employee_type = self._check_employee_object(
            employee, misp_object, employee_ref, identity_id
        )
        self.assertEqual(employee.roles, [employee_type])

    def _test_event_with_file_and_pe_indicator_objects(self, event):
        misp_objects, observable, pattern = self._run_indicator_from_objects_tests(event)
        self._check_file_and_pe_observable_object(observable, *misp_objects)
        _file, pe, section = misp_objects
        _filename, _md5, _sha1, _sha256, *_ = (
            attribute['value'] for attribute in _file['Attribute']
        )
        pattern = pattern[1:-1].split(' AND ')
        md5_, sha1_, sha256_, name_ = pattern[:4]
        self.assertEqual(md5_, f"file:hashes.MD5 = '{_md5}'")
        self.assertEqual(sha1_, f"file:hashes.'SHA-1' = '{_sha1}'")
        self.assertEqual(sha256_, f"file:hashes.'SHA-256' = '{_sha256}'")
        self.assertEqual(name_, f"file:name = '{_filename}'")
        self._check_pe_and_section_pattern(pattern[4:], pe, section)

    def _test_event_with_file_and_pe_observable_objects(self, event):
        misp_objects, observable = self._run_observable_from_objects_tests(event)
        self._check_file_and_pe_observable_object(observable, *misp_objects)

    def _test_event_with_file_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._check_file_observable_object(misp_object, observables, object_refs)
        _malware_sample, _filename, _md5, _sha1, _sha256, *_ = misp_object.attributes
        md5_, sha1_, sha256_, filename_, malware_sample_ = self._reassemble_pattern(pattern[1:-1])
        self.assertEqual(md5_, f"file:hashes.MD5 = '{_md5.value}'")
        self.assertEqual(sha1_, f"file:hashes.'SHA-1' = '{_sha1.value}'")
        self.assertEqual(sha256_, f"file:hashes.'SHA-256' = '{_sha256.value}'")
        self.assertEqual(filename_, f"file:name = '{_filename.value}'")
        ms_data, ms_filename, ms_md5, mime_type, encryption, decryption = malware_sample_.split(' AND ')
        data = _malware_sample.data
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(ms_data, f"(file:content_ref.payload_bin = '{data}'")
        filename, md5 = _malware_sample.value.split('|')
        self.assertEqual(ms_filename, f"file:content_ref.extensions.'{MISP_PROPERTY_EXTENSION_ID}'.filename = '{filename}'")
        self.assertEqual(ms_md5, f"file:content_ref.hashes.MD5 = '{md5}'")
        self.assertEqual(mime_type, f"file:content_ref.mime_type = 'application/zip'")
        self.assertEqual(encryption, f"file:content_ref.encryption_algorithm = 'mime-type-indicated'")
        self.assertEqual(decryption, f"file:content_ref.decryption_key = 'infected')")

    def _test_event_with_file_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._check_file_observable_object(misp_object, observables, object_refs)

    def _test_event_with_file_observable_object_attachment_only(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._check_file_observable_object_attachment_only(
            misp_object, observables, object_refs
        )

    def _test_event_with_hashlookup_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_hashlookup_observable_object(misp_object, observables[0], object_refs[0])
        filename, _, _, md5, sha1, sha256, ssdeep, tlsh, *_ = misp_object['Attribute']
        self.assertEqual(
            set(pattern[1:-1].split(' AND ')),
            {
                f"file:name = '{filename['value']}'",
                f"file:hashes.MD5 = '{md5['value']}'",
                f"file:hashes.'SHA-1' = '{sha1['value']}'",
                f"file:hashes.'SHA-256' = '{sha256['value']}'",
                f"file:hashes.SSDEEP = '{ssdeep['value']}'",
                f"file:hashes.TLSH = '{tlsh['value']}'",
            }
        )

    def _test_event_with_hashlookup_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_hashlookup_observable_object(misp_object, observables[0], object_refs[0])

    def _test_event_with_geolocation_object(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, location = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_ref = self._check_grouping_features(grouping, identity_id)[0]
        address, zipcode, city, country, countrycode, region, latitude, longitude, accuracy, altitude = (attribute['value'] for attribute in misp_object['Attribute'])
        self.assertEqual(location.type, 'location')
        self._assert_multiple_equal(
            location.id,
            object_ref,
            f"location--{misp_object['uuid']}"
        )
        timestamp = misp_object['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self.assertEqual(location.created, timestamp)
        self.assertEqual(location.modified, timestamp)
        self.assertEqual(location.labels[0], f'misp:name="{misp_object["name"]}"')
        self.assertEqual(location.labels[1], f'misp:meta-category="{misp_object["meta-category"]}"')
        self.assertEqual(location.street_address, address)
        self.assertEqual(location.postal_code, zipcode)
        self.assertEqual(location.city, city)
        self.assertEqual(location.country, countrycode)
        self.assertEqual(location.region, region)
        self.assertEqual(location.latitude, float(latitude))
        self.assertEqual(location.longitude, float(longitude))
        self.assertEqual(location.precision, float(accuracy) * 1000)
        self.assertEqual(self._misp_extension(location)['country'], country)
        self.assertEqual(self._misp_extension(location)['altitude'], altitude)

    def _test_event_with_http_request_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._check_http_request_observable_object(misp_object, observables, object_refs)
        ip_src, ip_dst, host, _, _, uri, url, _ = (
            attribute.value for attribute in misp_object.attributes
        )
        (src_type, src_value, dst_type, dst_value, host_type, host_value,
         req_value1, req_value2, *_) = pattern[1:-1].split(' AND ')
        prefix = 'network-traffic'
        self.assertEqual(src_type, f"({prefix}:src_ref.type = 'ipv4-addr'")
        self.assertEqual(src_value, f"{prefix}:src_ref.value = '{ip_src}')")
        self.assertEqual(dst_type, f"({prefix}:dst_ref.type = 'ipv4-addr'")
        self.assertEqual(dst_value, f"{prefix}:dst_ref.value = '{ip_dst}')")
        self.assertEqual(host_type, f"({prefix}:dst_ref.type = 'domain-name'")
        self.assertEqual(host_value, f"{prefix}:dst_ref.value = '{host}')")
        feature = "extensions.'http-request-ext'"
        self.assertEqual(req_value1, f"{prefix}:{feature}.request_value = '{uri}'")
        self.assertEqual(req_value2, f"{prefix}:{feature}.request_value = '{url}'")

    def _test_event_with_http_request_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._check_http_request_observable_object(misp_object, observables, object_refs)

    def _test_event_with_identity_object(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        created_by_ref_identity, grouping, identity = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(
            created_by_ref_identity, orgc, timestamp
        )
        object_ref = self._check_grouping_features(grouping, identity_id)[0]
        self.assertEqual(identity.type, 'identity')
        self._assert_multiple_equal(
            identity.id, object_ref, f"identity--{misp_object['uuid']}"
        )
        self.assertEqual(identity.created_by_ref, identity_id)
        name, contact_information, description, identity_class, roles = (
            attribute.value for attribute in misp_object.attributes
        )
        self.assertEqual(identity.name, name)
        self.assertEqual(identity.contact_information, contact_information)
        self.assertEqual(identity.description, description)
        self.assertEqual(identity.identity_class, identity_class)
        self.assertEqual(identity.roles, [roles])

    def _test_event_with_image_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._check_image_observable_object(misp_object, observables, object_refs)
        attachment, filename, url, _ = (attribute for attribute in misp_object['Attribute'])
        name, payload_bin, mime_type, name_ref, url_pattern = pattern[1:-1].split(' AND ')
        self.assertEqual(name, f"file:name = '{filename['value']}'")
        data = attachment['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(payload_bin, f"file:content_ref.payload_bin = '{data}'")
        self.assertEqual(mime_type, f"file:content_ref.mime_type = 'image/png'")
        self.assertEqual(
            name_ref,
            f"file:content_ref.extensions.'{MISP_PROPERTY_EXTENSION_ID}'"
            f".filename = '{attachment['value']}'"
        )
        self.assertEqual(url_pattern, f"file:content_ref.url = '{url['value']}'")

    def _test_event_with_image_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._check_image_observable_object(misp_object, observables, object_refs)

    def _test_event_with_intrusion_set_object(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, intrusion_set = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_ref = self._check_grouping_features(grouping, identity_id)[0]
        self._assert_multiple_equal(
            intrusion_set.id, object_ref, grouping['object_refs'][0],
            f"intrusion-set--{misp_object['uuid']}"
        )
        self._check_intrusion_set_object(intrusion_set, misp_object, identity_id)

    def _test_event_with_ip_port_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._check_ip_port_observable_object(misp_object, observables, object_refs)
        ip, _, domain, _ = (attribute['value'] for attribute in misp_object['Attribute'])
        ip_type, ip_value, domain_type, domain_value = pattern[1:-1].split(' AND ')
        prefix = 'network-traffic'
        self.assertEqual(ip_type, f"({prefix}:dst_ref.type = 'ipv4-addr'")
        self.assertEqual(ip_value, f"{prefix}:dst_ref.value = '{ip}')")
        self.assertEqual(domain_type, f"({prefix}:dst_ref.type = 'domain-name'")
        self.assertEqual(domain_value, f"{prefix}:dst_ref.value = '{domain}')")

    def _test_event_with_ip_port_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._check_ip_port_observable_object(misp_object, observables, object_refs)

    def _test_event_with_legal_entity_object(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, legal_entity = stix_objects
        timestamp = misp_object['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        legal_entity_ref = self._check_grouping_features(grouping, identity_id)[0]
        self._check_legal_entity_object_features(
            legal_entity, misp_object, legal_entity_ref, identity_id
        )

    def _test_event_with_lnk_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._check_lnk_observable_object(misp_object, observables, object_refs)
        filename, _, md5, sha1, sha256, malware_sample, *_ = misp_object.attributes
        name, md5_pattern, sha1_pattern, sha256_pattern, artifact = self._reassemble_pattern(pattern[1:-1])
        self.assertEqual(name, f"file:name = '{filename['value']}'")
        self.assertEqual(md5_pattern, f"file:hashes.MD5 = '{md5['value']}'")
        self.assertEqual(sha1_pattern, f"file:hashes.'SHA-1' = '{sha1['value']}'")
        self.assertEqual(sha256_pattern, f"file:hashes.'SHA-256' = '{sha256['value']}'")
        ms_data, ms_filename, ms_md5, mime_type, encryption, decryption = artifact.split(' AND ')
        data = malware_sample['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(ms_data, f"(file:content_ref.payload_bin = '{data}'")
        filename, md5 = malware_sample['value'].split('|')
        self.assertEqual(ms_filename, f"file:content_ref.extensions.'{MISP_PROPERTY_EXTENSION_ID}'.filename = '{filename}'")
        self.assertEqual(ms_md5, f"file:content_ref.hashes.MD5 = '{md5}'")
        self.assertEqual(mime_type, f"file:content_ref.mime_type = 'application/zip'")
        self.assertEqual(encryption, f"file:content_ref.encryption_algorithm = 'mime-type-indicated'")
        self.assertEqual(decryption, f"file:content_ref.decryption_key = 'infected')")

    def _test_event_with_lnk_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._check_lnk_observable_object(misp_object, observables, object_refs)

    def _test_event_with_mutex_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_mutex_observable_object(misp_object, observables[0], object_refs[0])
        _name = misp_object['Attribute'][0]['value']
        name_ = pattern[1:-1]
        self.assertEqual(name_, f"mutex:name = '{_name}'")

    def _test_event_with_mutex_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_mutex_observable_object(misp_object, observables[0], object_refs[0])

    def _test_event_with_netflow_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._check_netflow_observable_object(misp_object, observables, object_refs)
        ip_src, ip_dst, *_ = (attribute['value'] for attribute in misp_object['Attribute'])
        src_type, src_value, dst_type, dst_value = pattern[1:-1].split(' AND ')
        prefix = 'network-traffic'
        self.assertEqual(src_type, f"({prefix}:src_ref.type = 'ipv4-addr'")
        self.assertEqual(src_value, f"{prefix}:src_ref.value = '{ip_src}')")
        self.assertEqual(dst_type, f"({prefix}:dst_ref.type = 'ipv4-addr'")
        self.assertEqual(dst_value, f"{prefix}:dst_ref.value = '{ip_dst}')")

    def _test_event_with_netflow_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._check_netflow_observable_object(misp_object, observables, object_refs)

    def _test_event_with_network_connection_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._check_network_connection_observable_object(misp_object, observables, object_refs)
        _ip_src, _ip_dst, _, _, _hostname, *_ = (
            attribute['value'] for attribute in misp_object['Attribute']
        )
        ip_src_, ip_dst_, hostname_ = self._reassemble_pattern(pattern[1:-1])
        ip_src_type, ip_src_value = ip_src_.split(' AND ')
        self.assertEqual(ip_src_type, "(network-traffic:src_ref.type = 'ipv4-addr'")
        self.assertEqual(ip_src_value, f"network-traffic:src_ref.value = '{_ip_src}')")
        ip_dst_type, ip_dst_value = ip_dst_.split(' AND ')
        self.assertEqual(ip_dst_type, "(network-traffic:dst_ref.type = 'ipv4-addr'")
        self.assertEqual(ip_dst_value, f"network-traffic:dst_ref.value = '{_ip_dst}')")
        hostname_type, hostname_value = hostname_.split(' AND ')
        self.assertEqual(hostname_type, "(network-traffic:dst_ref.type = 'domain-name'")
        self.assertEqual(hostname_value, f"network-traffic:dst_ref.value = '{_hostname}')")

    def _test_event_with_network_connection_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._check_network_connection_observable_object(misp_object, observables, object_refs)

    def _test_event_with_network_socket_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._check_network_socket_observable_object(misp_object, observables, object_refs)
        _ip_src, _ip_dst, _, _, _hostname, *_ = (
            attribute['value'] for attribute in misp_object['Attribute']
        )
        ip_src_, ip_dst_, hostname_ = self._reassemble_pattern(pattern[1:-1])
        ip_src_type, ip_src_value = ip_src_.split(' AND ')
        self.assertEqual(ip_src_type, "(network-traffic:src_ref.type = 'ipv4-addr'")
        self.assertEqual(ip_src_value, f"network-traffic:src_ref.value = '{_ip_src}')")
        ip_dst_type, ip_dst_value = ip_dst_.split(' AND ')
        self.assertEqual(ip_dst_type, "(network-traffic:dst_ref.type = 'ipv4-addr'")
        self.assertEqual(ip_dst_value, f"network-traffic:dst_ref.value = '{_ip_dst}')")
        hostname_type, hostname_value = hostname_.split(' AND ')
        self.assertEqual(hostname_type, "(network-traffic:dst_ref.type = 'domain-name'")
        self.assertEqual(hostname_value, f"network-traffic:dst_ref.value = '{_hostname}')")

    def _test_event_with_network_socket_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._check_network_socket_observable_object(misp_object, observables, object_refs)

    def _test_event_with_news_agency_object(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, news_agency = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        news_agency_ref = self._check_grouping_features(grouping, identity_id)[0]
        name, address1, email1, phone1, address2, email2, phone2, link, attachment = (attribute['value'] for attribute in misp_object['Attribute'])
        self.assertEqual(news_agency.type, 'identity')
        self._assert_multiple_equal(
            news_agency.id,
            news_agency_ref,
            f"identity--{misp_object['uuid']}"
        )
        self.assertEqual(news_agency.identity_class, 'organization')
        timestamp = misp_object['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self.assertEqual(news_agency.created, timestamp)
        self.assertEqual(news_agency.modified, timestamp)
        self.assertEqual(news_agency.name, name)
        self.assertEqual(
            news_agency.contact_information,
            f"address: {address1}; {address2} / e-mail: {email1}; {email2} / phone-number: {phone1}; {phone2} / link: {link}"
        )
        self.assertEqual(self._misp_extension(news_agency)['attachment']['value'], attachment)
        data = misp_object['Attribute'][-1]['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(self._misp_extension(news_agency)['attachment']['data'], data)

    def _test_event_with_organisation_object(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, organization = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        organization_ref = self._check_grouping_features(grouping, identity_id)[0]
        name, description, address, email, phone, role, alias = (attribute['value'] for attribute in misp_object['Attribute'])
        self.assertEqual(organization.type, 'identity')
        self._assert_multiple_equal(
            organization.id, organization_ref, f"identity--{misp_object['uuid']}"
        )
        self.assertEqual(organization.identity_class, 'organization')
        timestamp = misp_object['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self.assertEqual(organization.created, timestamp)
        self.assertEqual(organization.modified, timestamp)
        self.assertEqual(organization.name, name)
        self.assertEqual(organization.description, description)
        self.assertEqual(
            organization.contact_information,
            f"address: {address} / e-mail: {email} / phone-number: {phone}"
        )
        self.assertEqual(organization.roles, [role])
        self.assertEqual(self._misp_extension(organization)['alias'], alias)

    def _test_event_with_patterning_language_objects(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        crs, nova, sigma, suricata, wazuh, yara = self.parser._misp_event.objects
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        (identity, grouping, crs_indicator, nova_indicator, sigma_indicator,
         suricata_indicator, wazuh_indicator, yara_indicator) = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        crs_ref, nova_ref, sigma_ref, suricata_ref, wazuh_ref, yara_ref = self._check_grouping_features(
            grouping, identity_id
        )
        self._check_object_indicator_features(crs_indicator, crs, identity_id, crs_ref)
        rule_id, rule = crs['Attribute']
        self.assertEqual(crs_indicator.pattern, rule['value'])
        self.assertEqual(crs_indicator.pattern_type, 'crs')
        self.assertEqual(crs_indicator.name, rule_id['value'])
        self._check_object_indicator_features(nova_indicator, nova, identity_id, nova_ref)
        rule, name = nova['Attribute']
        self.assertEqual(nova_indicator.pattern, rule['value'])
        self.assertEqual(nova_indicator.pattern_type, 'nova')
        self.assertEqual(nova_indicator.name, name['value'])
        self._check_object_indicator_features(sigma_indicator, sigma, identity_id, sigma_ref)
        rule, context, reference, name, comment = sigma['Attribute']
        self.assertEqual(sigma_indicator.pattern, rule['value'])
        self.assertEqual(sigma_indicator.pattern_type, rule['type'])
        self.assertEqual(sigma_indicator.external_references[0].url, reference['value'])
        self.assertEqual(self._misp_extension(sigma_indicator)['context'], context['value'])
        self._check_object_indicator_features(suricata_indicator, suricata, identity_id, suricata_ref)
        rule, version, comment, ref = suricata['Attribute']
        self.assertEqual(suricata_indicator.pattern, rule['value'])
        self.assertEqual(suricata_indicator.pattern_type, rule['type'])
        self.assertEqual(suricata_indicator.pattern_version, version['value'])
        self.assertEqual(suricata_indicator.description, comment['value'])
        self.assertEqual(suricata_indicator.external_references[0].url, ref['value'])
        self._check_object_indicator_features(wazuh_indicator, wazuh, identity_id, wazuh_ref)
        rule, rule_id = wazuh['Attribute']
        self.assertEqual(wazuh_indicator.pattern, rule['value'])
        self.assertEqual(wazuh_indicator.pattern_type, 'wazuh')
        self.assertEqual(wazuh_indicator.name, rule_id['value'])
        self._check_object_indicator_features(yara_indicator, yara, identity_id, yara_ref)
        rule, version, comment, name = yara['Attribute']
        self.assertEqual(yara_indicator.pattern, rule['value'])
        self.assertEqual(yara_indicator.pattern_type, rule['type'])
        self.assertEqual(yara_indicator.pattern_version, version['value'])
        self.assertEqual(yara_indicator.description, comment['value'])
        self.assertEqual(yara_indicator.name, name['value'])

    def _test_event_with_pe_and_section_indicator_object(self, event):
        misp_objects, observable, pattern = self._run_indicator_from_objects_tests(event)
        self._check_pe_and_section_observable(observable, *misp_objects)
        self._check_pe_and_section_pattern(pattern[1:-1].split(' AND '), *misp_objects)

    def _test_event_with_pe_and_section_observable_object(self, event):
        misp_objects, observable = self._run_observable_from_objects_tests(event)
        self._check_pe_and_section_observable(observable, *misp_objects)

    def _test_event_with_person_object(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, person = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        person_ref = self._check_grouping_features(grouping, identity_id)[0]
        role = self._check_person_object(
            person, misp_object, person_ref, identity_id
        )
        self.assertEqual(person.roles, [role])

    def _test_event_with_process_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._check_process_observable_object(misp_object, observables, object_refs)
        _pid, _, _, _, _image, _parent_image, *_ = (
            attribute['value'] for attribute in misp_object['Attribute']
        )
        pid_, image_, parent_image_ = pattern[1:-1].split(' AND ')
        self.assertEqual(pid_, f"process:pid = '{_pid}'")
        self.assertEqual(image_, f"process:image_ref.name = '{_image}'")
        self.assertEqual(parent_image_, f"process:parent_ref.image_ref.name = '{_parent_image}'")

    def _test_event_with_process_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._check_process_observable_object(misp_object, observables, object_refs)

    def _test_event_with_registry_key_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_registry_key_observable_object(misp_object, observables[0], object_refs[0])
        key = misp_object['Attribute'][0]['value'].replace('\\', '\\\\')
        key_ = pattern[1:-1]
        self.assertEqual(key_, f"windows-registry-key:key = '{key}'")

    def _test_event_with_registry_key_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_registry_key_observable_object(misp_object, observables[0], object_refs[0])

    def _test_event_with_registry_key_and_values_indicator_object(self, event):
        for misp_object in event['Object']:
            for attribute in misp_object['Attribute']:
                attribute['to_ids'] = True
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        registry_key, value1, value2 = self.parser._misp_event.objects
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        (identity, grouping, observed_data, observable,
         indicator, relationship) = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        od_ref, observable_ref, indicator_ref, relationship_ref = (
            self._check_grouping_features(grouping, identity_id)
        )
        self._assert_multiple_equal(
            observed_data.object_refs[0], observable.id, observable_ref,
            f"windows-registry-key--{registry_key['uuid']}"
        )
        self._check_object_indicator_features(
            indicator, registry_key, identity_id, indicator_ref
        )
        self.assertEqual(relationship.id, relationship_ref)
        self.assertEqual(relationship.relationship_type, 'based-on')
        self.assertEqual(relationship.source_ref, indicator_ref)
        self.assertEqual(relationship.target_ref, od_ref)
        key, hive, modified = (
            attribute['value'] for attribute in registry_key['Attribute']
        )
        name1, data1, data_type1 = (
            attribute['value'] for attribute in value1['Attribute']
        )
        name2, data2, data_type2 = (
            attribute['value'] for attribute in value2['Attribute']
        )
        self.assertEqual(
            set(indicator.pattern[1:-1].split(' AND ')),
            {
                f"windows-registry-key:key = "
                f"'{self._sanitise_registry_key_value(key)}'",
                f"windows-registry-key:modified_time = "
                f"'{self._datetime_from_str(modified)}'",
                f"windows-registry-key:extensions.'{MISP_PROPERTY_EXTENSION_ID}'.hive = '{hive}'",
                f"windows-registry-key:values[0].data = '{data1}'",
                f"windows-registry-key:values[0].data_type = '{data_type1}'",
                f"windows-registry-key:values[0].name = '{name1}'",
                f"windows-registry-key:values[1].data = '{data2}'",
                f"windows-registry-key:values[1].data_type = '{data_type2}'",
                f"windows-registry-key:values[1].name = '{name2}'",
            }
        )

    def _test_event_with_registry_key_and_values_observable_object(self, event):
        self._remove_object_ids_flags(event)
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        registry_key, value1, value2 = self.parser._misp_event.objects
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, observed_data, observable = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        observed_data_id, object_ref = self._check_grouping_features(
            grouping, identity_id
        )
        self.assertEqual(len(observed_data.object_refs), 1)
        self._assert_multiple_equal(
            observed_data.object_refs[0], object_ref, observable.id,
            f"windows-registry-key--{registry_key['uuid']}"
        )
        self._check_object_observable_features(
            observed_data, registry_key, identity_id, observed_data_id
        )
        key, hive, modified = (
            attribute['value'] for attribute in registry_key['Attribute']
        )
        self.assertEqual(observable.type, 'windows-registry-key')
        self.assertEqual(observable.key, key)
        self.assertEqual(self._misp_extension(observable)['hive'], hive)
        if not isinstance(modified, datetime):
            modified = self._datetime_from_str(modified)
        self.assertEqual(observable.modified_time.timestamp(), modified.timestamp())
        values = observable['values']
        self.assertEqual(len(values), 2)
        for registry_value, misp_value in zip(values, (value1, value2)):
            name, data, data_type = (
                attribute['value'] for attribute in misp_value['Attribute']
            )
            self.assertEqual(registry_value.name, name)
            self.assertEqual(registry_value.data, data)
            self.assertEqual(registry_value.data_type, data_type)

    def _test_event_with_registry_key_and_values_custom_observable_object(
            self, event):
        self._remove_object_ids_flags(event)
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        registry_key, value1, value2 = self.parser._misp_event.objects
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, observed_data, observable = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        observed_data_id, object_ref = self._check_grouping_features(
            grouping, identity_id
        )
        self.assertEqual(len(observed_data.object_refs), 1)
        self._assert_multiple_equal(
            observed_data.object_refs[0], object_ref, observable.id,
            f"windows-registry-key--{registry_key['uuid']}"
        )
        self._check_object_observable_features(
            observed_data, registry_key, identity_id, observed_data_id
        )
        key, hive, modified = (
            attribute['value'] for attribute in registry_key['Attribute']
        )
        self.assertEqual(observable.type, 'windows-registry-key')
        self.assertEqual(observable.key, key)
        self.assertEqual(self._misp_extension(observable)['hive'], hive)
        if not isinstance(modified, datetime):
            modified = self._datetime_from_str(modified)
        self.assertEqual(
            observable.modified_time.timestamp(), modified.timestamp()
        )
        values = observable['values']
        self.assertEqual(len(values), 2)
        rooms = self._misp_extension(observable)['values']
        self.assertEqual(list(rooms), ['0', '1'])
        for registry_value, room, misp_value in zip(
                values, rooms.values(), (value1, value2)):
            name, data, data_type, custom = (
                attribute['value'] for attribute in misp_value['Attribute']
            )
            self.assertEqual(registry_value.name, name)
            self.assertEqual(registry_value.data, data)
            self.assertEqual(registry_value.data_type, data_type)
            self.assertNotIn('x_misp_benign', registry_value)
            self.assertEqual(room, {'benign': custom})

    def _test_event_with_script_objects(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        malware_script, tool_script = self.parser._misp_event.objects
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, malware, tool = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        malware_ref, tool_ref = self._check_grouping_features(grouping, identity_id)
        language, comment, name, script, script_attachment, state = malware_script['Attribute']
        self._assert_multiple_equal(malware.id, malware_ref, f"malware--{malware_script['uuid']}")
        self.assertEqual(malware.type, 'malware')
        self.assertEqual(malware.implementation_languages, [language['value']])
        self.assertEqual(malware.name, name['value'])
        self.assertEqual(malware.description, comment['value'])
        malware_extension = self._misp_extension(malware)
        self.assertEqual(malware_extension['script'], script['value'])
        self.assertEqual(
            malware_extension['script_as_attachment']['value'],
            script_attachment['value']
        )
        data = script_attachment['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(malware_extension['script_as_attachment']['data'], data)
        self.assertEqual(malware_extension['state'], state['value'])
        self.assertEqual(malware.is_family, False)
        language, comment, name, script, script_attachment, state = tool_script['Attribute']
        self._assert_multiple_equal(tool.id, tool_ref, f"tool--{tool_script['uuid']}")
        self.assertEqual(tool.type, 'tool')
        self.assertEqual(tool.name, name['value'])
        self.assertEqual(tool.description, comment['value'])
        tool_extension = self._misp_extension(tool)
        self.assertEqual(tool_extension['language'], language['value'])
        self.assertEqual(tool_extension['script'], script['value'])
        self.assertEqual(
            tool_extension['script_as_attachment']['value'],
            script_attachment['value']
        )
        data = script_attachment['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        self.assertEqual(tool_extension['script_as_attachment']['data'], data)
        self.assertEqual(tool_extension['state'], state['value'])

    def _test_event_with_url_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_url_observable_object(misp_object, observables[0], object_refs[0])
        _url, _domain, _host, _ip, _ = (
            attribute['value'] for attribute in misp_object['Attribute']
        )
        url_, domain_, host_, ip_ = pattern[1:-1].split(' AND ')
        self.assertEqual(url_, f"url:value = '{_url}'")
        self.assertEqual(domain_, f"url:extensions.'{MISP_PROPERTY_EXTENSION_ID}'.domain = '{_domain}'")
        self.assertEqual(host_, f"url:extensions.'{MISP_PROPERTY_EXTENSION_ID}'.host = '{_host}'")
        self.assertEqual(ip_, f"url:extensions.'{MISP_PROPERTY_EXTENSION_ID}'.misp_ip = '{_ip}'")

    def _test_event_with_url_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_url_observable_object(misp_object, observables[0], object_refs[0])

    def _test_event_with_user_account_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_user_account_observable_object(misp_object, observables[0], object_refs[0])
        _username = misp_object['Attribute'][0]['value']
        username_ = pattern[1:-1]
        self.assertEqual(username_, f"user-account:account_login = '{_username}'")

    def _test_event_with_user_account_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_user_account_observable_object(misp_object, observables[0], object_refs[0])

    def _test_event_with_vulnerability_object(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        misp_object = self.parser._misp_event.objects[0]
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, vulnerability = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_ref = self._check_grouping_features(grouping, identity_id)[0]
        self._check_object_vulnerability_features(vulnerability, misp_object, identity_id, object_ref)

    def _test_event_with_x509_indicator_object(self, event):
        misp_object, observables, object_refs, pattern = self._run_indicator_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_x509_observable_object(misp_object, observables[0], object_refs[0])
        _issuer, *_, _md5, _sha1 = (attribute['value'] for attribute in misp_object['Attribute'])
        md5_, sha1_, issuer_ = pattern[1:-1].split(' AND ')
        self.assertEqual(md5_, f"x509-certificate:hashes.MD5 = '{_md5}'")
        self.assertEqual(sha1_, f"x509-certificate:hashes.'SHA-1' = '{_sha1}'")
        self.assertEqual(issuer_, f"x509-certificate:issuer = '{_issuer}'")

    def _test_event_with_x509_observable_object(self, event):
        misp_object, observables, object_refs = self._run_observable_from_object_tests(event)
        self._assert_multiple_equal(len(observables), len(object_refs), 1)
        self._check_x509_observable_object(
            misp_object, observables[0], object_refs[0]
        )

    def _test_object_references(self, event):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        (ap_object, as_object, btc_object, coa_object, ip_object,
         person_object, vuln_object) = self.parser._misp_event.objects
        stix_objects = self._check_bundle_features(21)
        self._check_spec_versions(stix_objects)
        (identity, grouping, attack_pattern, observed_data1, autonomous_system,
         custom, coa, observed_data2, network_traffic, _, indicator,
         person, vulnerability, *relationships) = stix_objects
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        grouping_refs = self._check_grouping_features(grouping, identity_id)
        (ap_ref, observed_data1_ref, as_ref, custom_ref, coa_ref,
         observed_data2_ref, nt_ref, _, indicator_ref, person_ref,
         vuln_ref, *relationship_refs) = grouping_refs
        self._assert_multiple_equal(
            attack_pattern.id, ap_ref, f"attack-pattern--{ap_object['uuid']}"
        )
        self._assert_multiple_equal(
            observed_data1.id, observed_data1_ref, f"observed-data--{as_object['uuid']}"
        )
        self._assert_multiple_equal(
            autonomous_system.id, as_ref, f"autonomous-system--{as_object['uuid']}"
        )
        self._assert_multiple_equal(
            custom.id, custom_ref, f"misp-object--{btc_object['uuid']}"
        )
        self._assert_multiple_equal(
            coa.id, coa_ref, f"course-of-action--{coa_object['uuid']}"
        )
        self._assert_multiple_equal(
            observed_data2.id, observed_data2_ref, f"observed-data--{ip_object['uuid']}"
        )
        self._assert_multiple_equal(
            network_traffic.id, nt_ref, f"network-traffic--{ip_object['uuid']}"
        )
        self._assert_multiple_equal(
            indicator.id, indicator_ref, f"indicator--{ip_object['uuid']}"
        )
        self._assert_multiple_equal(
            person.id, person_ref, f"identity--{person_object['uuid']}"
        )
        self._assert_multiple_equal(
            vulnerability.id, vuln_ref, f"vulnerability--{vuln_object['uuid']}"
        )
        for relationship, relationship_ref in zip(relationships, relationship_refs):
            self.assertEqual(relationship.id, relationship_ref)
        (ap_od_relation, od_od_relation, custom_od_relation, coa_vuln_relation,
         od_coa_relation, ind_od_relation, id_od_relation, vuln_ind_relation) = relationships
        timestamp = ap_object['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self._check_relationship_features(
            ap_od_relation, ap_ref, observed_data2_ref, 'threatens', timestamp
        )
        timestamp = as_object['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self._check_relationship_features(
            od_od_relation, observed_data1_ref, observed_data2_ref, 'includes', timestamp
        )
        timestamp = btc_object['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self._check_relationship_features(
            custom_od_relation, custom_ref, observed_data2_ref, 'connected-to', timestamp
        )
        timestamp = coa_object['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self._check_relationship_features(
            coa_vuln_relation, coa_ref, vuln_ref, 'protects-against', timestamp
        )
        timestamp = ip_object['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self._check_relationship_features(
            od_coa_relation, observed_data2_ref, coa_ref, 'protected-with', timestamp
        )
        self._check_relationship_features(
            ind_od_relation, indicator_ref, observed_data2_ref, 'based-on', timestamp
        )
        timestamp = person_object['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self._check_relationship_features(
            id_od_relation, person_ref, observed_data2_ref, 'owns', timestamp
        )
        timestamp = vuln_object['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self._check_relationship_features(
            vuln_ind_relation, vuln_ref, observed_data2_ref, 'affects', timestamp
        )

    # A MISP value goes into a native STIX integer property only as the
    # decimal digits stix2 writes back: any other spelling is carried
    # verbatim under its custom property name, with one warning, where the
    # record holds the relations no property maps

    def _parse_non_canonical(self, event):
        self.parser = MISPtoSTIX21Parser()
        self.parser.parse_misp_event(self._parser_input(event))
        self.assertEqual(self.parser.errors, {})
        self._strip_misp_extensions()
        return self.parser.warnings.get(event['Event']['uuid'], [])

    def _record_observables(self):
        observed_data, = (
            stix_object for stix_object in self.parser.stix_objects
            if stix_object.type == 'observed-data'
        )
        return {
            stix_object.id: stix_object
            for stix_object in self.parser.stix_objects
            if stix_object.id in observed_data.object_refs
        }

    def _test_event_with_process_object_non_canonical_pids(self):
        relations = ('pid', 'parent-pid', 'child-pid')
        for value in self._NON_CANONICAL_TEXT:
            with self.subTest(value=value):
                event = get_event_with_process_object()
                misp_object = self._spell_object_relations(
                    event, 'process', dict.fromkeys(relations, value)
                )
                record = self._object_record(misp_object)
                self.assertEqual(
                    self._parse_non_canonical(event),
                    [
                        self._non_canonical_number_warning(
                            relation, value, record
                        ) for relation in relations
                    ]
                )
                observables = self._record_observables()
                process = observables.pop(f"process--{misp_object['uuid']}")
                for feature in ('pid', 'child_refs'):
                    self.assertNotIn(feature, process)
                extension = self._misp_extension(process)
                self.assertEqual(extension['pid'], value)
                self.assertEqual(extension['parent_pid'], value)
                self.assertEqual(extension['child_pid'], value)
                parent_pid = next(
                    attribute for attribute in misp_object['Attribute']
                    if attribute['object_relation'] == 'parent-pid'
                )
                self.assertEqual(
                    process.parent_ref, f"process--{parent_pid['uuid']}"
                )
                parent = observables.pop(process.parent_ref)
                self.assertNotIn('pid', parent)
                self.assertEqual(
                    observables[parent.image_ref].name, 'parent_process.exe'
                )
                self.assertEqual(
                    sorted(observable.type for observable in observables.values()),
                    ['file', 'file']
                )
        event = get_event_with_process_object()
        misp_object = self._spell_object_relations(
            event, 'process',
            {'pid': '-3', 'parent-pid': '31', 'child-pid': '31'}
        )
        self.assertEqual(self._parse_non_canonical(event), [])
        observables = self._record_observables()
        process = observables[f"process--{misp_object['uuid']}"]
        self.assertEqual(process.pid, -3)
        self.assertEqual(observables[process.parent_ref].pid, 31)
        child_ref, = process.child_refs
        self.assertEqual(observables[child_ref].pid, 31)

    def _test_event_with_process_object_non_canonical_parent_pid_alone(self):
        # Nothing is left for a parent process to hold natively: a parent
        # relation only a custom property holds stays with the process too
        for extra in ((), (('text', 'parent-guid', 'guid-1'),)):
            with self.subTest(extra=extra):
                event = get_event_with_process_object()
                misp_object = event['Event']['Object'][0]
                misp_object['Attribute'] = [
                    attribute for attribute in misp_object['Attribute']
                    if attribute['object_relation'] != 'parent-image'
                ]
                self._spell_object_relations(
                    event, 'process', {'parent-pid': '0x1f'}, *extra
                )
                self.assertEqual(
                    self._parse_non_canonical(event),
                    [
                        self._non_canonical_number_warning(
                            'parent-pid', '0x1f', self._object_record(misp_object)
                        )
                    ]
                )
                observables = self._record_observables()
                process = observables[f"process--{misp_object['uuid']}"]
                self.assertNotIn('parent_ref', process)
                self.assertEqual(self._misp_extension(process)['parent_pid'], '0x1f')
                if extra:
                    self.assertEqual(self._misp_extension(process)['parent_guid'], 'guid-1')
                self.assertEqual(
                    sorted(observable.type for observable in observables.values()),
                    ['file', 'process', 'process']
                )

    def _test_event_with_process_object_left_with_custom_properties_only(self):
        # A STIX 2.1 process name is a custom property: the process cannot be
        # built without its pid and goes out whole as the custom object, with
        # no indicator next to it
        for to_ids in (False, True):
            with self.subTest(to_ids=to_ids):
                event = get_event_with_process_object()
                misp_object = event['Event']['Object'][0]
                misp_object['Attribute'] = [
                    attribute for attribute in misp_object['Attribute']
                    if attribute['object_relation'] in ('pid', 'name')
                ]
                pid, _ = misp_object['Attribute']
                pid.update({'value': '0x1f', 'to_ids': to_ids})
                self.assertEqual(
                    self._parse_non_canonical(event),
                    [
                        self._non_canonical_number_warning(
                            'pid', '0x1f', self._object_record(misp_object)
                        )
                    ]
                )
                *_, custom = self.parser.stix_objects
                self.assertEqual(
                    [stix_object.type for stix_object in self.parser.stix_objects],
                    ['identity', 'grouping', 'misp-object']
                )
                self.assertEqual(
                    [(attribute['object_relation'], attribute['value'])
                     for attribute in custom.attributes],
                    [('pid', '0x1f'), ('name', 'TestProcess')]
                )

    def _test_event_with_user_account_object_non_canonical_group_id(self):
        for value in self._NON_CANONICAL_TEXT:
            with self.subTest(value=value):
                event = get_event_with_user_account_object()
                misp_object = self._spell_object_relations(
                    event, 'user-account', {'group-id': value}
                )
                self.assertEqual(
                    self._parse_non_canonical(event),
                    [
                        self._non_canonical_number_warning(
                            'group-id', value, self._object_record(misp_object)
                        )
                    ]
                )
                user_account = self._record_observables()[
                    f"user-account--{misp_object['uuid']}"
                ]
                extension = user_account.extensions['unix-account-ext']
                self.assertNotIn('gid', extension)
                self.assertEqual(self._misp_extension(user_account)['group_id'], value)
        event = get_event_with_user_account_object()
        misp_object = self._spell_object_relations(
            event, 'user-account', {'group-id': '-3'}
        )
        self.assertEqual(self._parse_non_canonical(event), [])
        user_account = self._record_observables()[
            f"user-account--{misp_object['uuid']}"
        ]
        self.assertEqual(user_account.extensions['unix-account-ext'].gid, -3)

    def _test_event_with_x509_object_non_canonical_exponent(self):
        for value in self._NON_CANONICAL_TEXT:
            with self.subTest(value=value):
                event = get_event_with_x509_object()
                misp_object = self._spell_object_relations(
                    event, 'x509', {'pubkey-info-exponent': value}
                )
                self.assertEqual(
                    self._parse_non_canonical(event),
                    [
                        self._non_canonical_number_warning(
                            'pubkey-info-exponent', value,
                            self._object_record(misp_object)
                        )
                    ]
                )
                x509 = self._record_observables()[
                    f"x509-certificate--{misp_object['uuid']}"
                ]
                self.assertNotIn('subject_public_key_exponent', x509)
                self.assertEqual(self._misp_extension(x509)['pubkey_info_exponent'], value)
        event = get_event_with_x509_object()
        misp_object = self._spell_object_relations(
            event, 'x509', {'pubkey-info-exponent': '-3'}
        )
        self.assertEqual(self._parse_non_canonical(event), [])
        x509 = self._record_observables()[
            f"x509-certificate--{misp_object['uuid']}"
        ]
        self.assertEqual(x509.subject_public_key_exponent, -3)
        # A STIX 2.1 certificate cannot be built without a native property:
        # it goes out whole as the custom object, with no indicator
        for to_ids in (False, True):
            with self.subTest(to_ids=to_ids):
                event = get_event_with_x509_object()
                misp_object = event['Event']['Object'][0]
                misp_object['Attribute'] = [
                    attribute for attribute in misp_object['Attribute']
                    if attribute['object_relation'] == 'pubkey-info-exponent'
                ]
                misp_object['Attribute'][0].update(
                    {'value': '0x1f', 'to_ids': to_ids}
                )
                self.assertEqual(
                    self._parse_non_canonical(event),
                    [
                        self._non_canonical_number_warning(
                            'pubkey-info-exponent', '0x1f',
                            self._object_record(misp_object)
                        )
                    ]
                )
                self.assertEqual(
                    [stix_object.type for stix_object in self.parser.stix_objects],
                    ['identity', 'grouping', 'misp-object']
                )

    def _test_event_with_file_objects_non_canonical_sizes(self):
        for name, relation, property_name, fixture in (
                ('file', 'size-in-bytes', 'size_in_bytes',
                 get_event_with_file_object),
                ('lnk', 'size-in-bytes', 'size_in_bytes',
                 get_event_with_lnk_object),
                ('hashlookup', 'FileSize', 'filesize',
                 get_event_with_hashlookup_object)):
            for value in self._NON_CANONICAL_VALIDATED:
                with self.subTest(name=name, value=value):
                    event = fixture()
                    misp_object = self._spell_object_relations(
                        event, name, {relation: value}
                    )
                    self.assertEqual(
                        self._parse_non_canonical(event),
                        [
                            self._non_canonical_number_warning(
                                relation, value,
                                self._object_record(misp_object)
                            )
                        ]
                    )
                    file_object = self._record_observables()[
                        f"file--{misp_object['uuid']}"
                    ]
                    self.assertNotIn('size', file_object)
                    self.assertEqual(
                        self._misp_extension(file_object)[property_name], value
                    )
            with self.subTest(name=name, value='31'):
                event = fixture()
                misp_object = self._spell_object_relations(
                    event, name, {relation: '31'}
                )
                self.assertEqual(self._parse_non_canonical(event), [])
                file_object = self._record_observables()[
                    f"file--{misp_object['uuid']}"
                ]
                self.assertEqual(file_object.size, 31)

    def _test_event_with_pe_objects_non_canonical_numbers(self):
        # The values go to the room of the PE, those of a section to its
        # item in the room's sections, an optional header left empty is
        # dropped, and the sections stay
        for value, sections, section_size in (
                ('007', '007', '007'), ('٣', '٣', '٣'),
                ('0x1f', '8', '305152')):
            with self.subTest(value=value):
                event = get_event_with_file_and_pe_objects()
                file_object = self._spell_object_relations(event, 'file', {})
                pe_object = self._spell_object_relations(
                    event, 'pe',
                    {'entrypoint-address': value, 'number-sections': sections}
                )
                section_object = self._spell_object_relations(
                    event, 'pe-section', {'size-in-bytes': section_size}
                )
                warnings = [
                    self._non_canonical_number_warning(
                        'number-sections', sections,
                        self._object_record(pe_object)
                    ),
                    self._non_canonical_number_warning(
                        'entrypoint-address', value,
                        self._object_record(pe_object)
                    ),
                    self._non_canonical_number_warning(
                        'size-in-bytes', section_size,
                        self._object_record(section_object)
                    )
                ]
                if value == '0x1f':
                    warnings = warnings[1:2]
                self.assertEqual(self._parse_non_canonical(event), warnings)
                _file = self._record_observables()[
                    f"file--{file_object['uuid']}"
                ]
                extension = _file.extensions['windows-pebinary-ext']
                room = self._misp_extension(_file)['windows_pebinary_ext']
                self.assertNotIn('optional_header', extension)
                self.assertEqual(room['entrypoint_address'], value)
                section, = extension.sections
                self.assertEqual(section.name, '.rsrc')
                if value == '0x1f':
                    self.assertEqual(extension.number_of_sections, 8)
                    self.assertEqual(section.size, 305152)
                    self.assertNotIn('sections', room)
                    continue
                self.assertNotIn('number_of_sections', extension)
                self.assertEqual(room['number_sections'], value)
                self.assertNotIn('size', section)
                self.assertEqual(
                    room['sections'], {'0': {'size_in_bytes': value}}
                )
        event = get_event_with_file_and_pe_objects()
        file_object = self._spell_object_relations(event, 'file', {})
        self._spell_object_relations(
            event, 'pe', {'entrypoint-address': '-3', 'number-sections': '31'}
        )
        self._spell_object_relations(
            event, 'pe-section', {'size-in-bytes': '31'}
        )
        self.assertEqual(self._parse_non_canonical(event), [])
        extension = self._record_observables()[
            f"file--{file_object['uuid']}"
        ].extensions['windows-pebinary-ext']
        self.assertEqual(extension.optional_header.address_of_entry_point, -3)
        self.assertEqual(extension.number_of_sections, 31)
        self.assertEqual(extension.sections[0].size, 31)

    def _test_event_with_pe_section_object_non_canonical_entropy(self):
        # A nan or an infinity in the native property made the whole bundle
        # unserialisable
        for value in self._NON_CANONICAL_FLOAT:
            with self.subTest(value=value):
                event = get_event_with_file_and_pe_objects()
                file_object = self._spell_object_relations(event, 'file', {})
                section_object = self._spell_object_relations(
                    event, 'pe-section', {'entropy': value}
                )
                self.assertEqual(
                    self._parse_non_canonical(event),
                    [
                        self._non_canonical_number_warning(
                            'entropy', value,
                            self._object_record(section_object),
                            kind='decimal number'
                        )
                    ]
                )
                _file = self._record_observables()[
                    f"file--{file_object['uuid']}"
                ]
                section, = _file.extensions['windows-pebinary-ext'].sections
                self.assertNotIn('entropy', section)
                self.assertEqual(
                    self._misp_extension(_file)['windows_pebinary_ext'][
                        'sections'
                    ],
                    {'0': {'entropy': value}}
                )
                self.parser.bundle.serialize()
        for value, number in (('7.5', 7.5), ('-1.5e3', -1500.0), ('7', 7.0)):
            with self.subTest(value=value):
                event = get_event_with_file_and_pe_objects()
                file_object = self._spell_object_relations(event, 'file', {})
                self._spell_object_relations(
                    event, 'pe-section', {'entropy': value}
                )
                self.assertEqual(self._parse_non_canonical(event), [])
                section, = self._record_observables()[
                    f"file--{file_object['uuid']}"
                ].extensions['windows-pebinary-ext'].sections
                self.assertEqual(section.entropy, number)

    def _test_event_with_geolocation_object_non_canonical_coordinates(self):
        # stix2 refuses a coordinate without its other half, and a precision
        # without the coordinate: both go custom with the non canonical half
        for relation, other, other_value in (
                ('latitude', 'longitude', '-76.771389'),
                ('longitude', 'latitude', '39.108889')):
            for value in self._NON_CANONICAL_FLOAT:
                with self.subTest(relation=relation, value=value):
                    event = get_event_with_geolocation_object()
                    misp_object = self._spell_object_relations(
                        event, 'geolocation', {relation: value}
                    )
                    self.assertEqual(
                        self._parse_non_canonical(event),
                        [
                            self._non_canonical_number_warning(
                                relation, value,
                                self._object_record(misp_object),
                                kind='decimal number'
                            )
                        ]
                    )
                    location, = (
                        stix_object for stix_object in self.parser.stix_objects
                        if stix_object.type == 'location'
                    )
                    for feature in ('latitude', 'longitude', 'precision'):
                        self.assertNotIn(feature, location)
                    self.assertEqual(
                        self._misp_extension(location)[relation], value
                    )
                    self.assertEqual(
                        self._misp_extension(location)[other], other_value
                    )
                    self.assertEqual(self._misp_extension(location)['accuracy_radius'], '1')
                    self.assertEqual(location.country, 'US')
                    self.parser.bundle.serialize()
        for value in self._NON_CANONICAL_FLOAT:
            with self.subTest(relation='accuracy-radius', value=value):
                event = get_event_with_geolocation_object()
                misp_object = self._spell_object_relations(
                    event, 'geolocation', {'accuracy-radius': value}
                )
                self.assertEqual(
                    self._parse_non_canonical(event),
                    [
                        self._non_canonical_number_warning(
                            'accuracy-radius', value,
                            self._object_record(misp_object),
                            kind='decimal number'
                        )
                    ]
                )
                location, = (
                    stix_object for stix_object in self.parser.stix_objects
                    if stix_object.type == 'location'
                )
                self.assertNotIn('precision', location)
                self.assertEqual(self._misp_extension(location)['accuracy_radius'], value)
                self.assertEqual(location.latitude, 39.108889)
                self.assertEqual(location.longitude, -76.771389)
                self.parser.bundle.serialize()
        with self.subTest(relation='accuracy-radius', value='1e306'):
            # Canonical in kilometres, but an infinity in metres
            event = get_event_with_geolocation_object()
            self._spell_object_relations(
                event, 'geolocation', {'accuracy-radius': '1e306'}
            )
            self.assertEqual(self._parse_non_canonical(event), [])
            location, = (
                stix_object for stix_object in self.parser.stix_objects
                if stix_object.type == 'location'
            )
            self.assertNotIn('precision', location)
            self.assertEqual(self._misp_extension(location)['accuracy_radius'], '1e306')
            self.parser.bundle.serialize()
        with self.subTest(place=False):
            # With no country or region left, stix2 refuses the location: the
            # object goes out whole as the custom object, with no error
            event = get_event_with_geolocation_object()
            misp_object = self._spell_object_relations(
                event, 'geolocation', {'latitude': 'nan'}
            )
            misp_object['Attribute'] = [
                attribute for attribute in misp_object['Attribute']
                if attribute['object_relation'] not in ('countrycode', 'region')
            ]
            self.assertEqual(
                self._parse_non_canonical(event),
                [
                    self._non_canonical_number_warning(
                        'latitude', 'nan', self._object_record(misp_object),
                        kind='decimal number'
                    )
                ]
            )
            self.assertEqual(
                [stix_object.type for stix_object in self.parser.stix_objects],
                ['identity', 'grouping', 'misp-object']
            )
            *_, custom = self.parser.stix_objects
            self.assertIn(
                ('latitude', 'nan'),
                [(attribute['object_relation'], attribute['value'])
                 for attribute in custom.attributes]
            )

    def _test_event_with_network_objects_non_canonical_numbers(self):
        ports = {
            'src-port': ('src_port', 'src_port'),
            'dst-port': ('dst_port', 'dst_port')
        }
        cases = (
            ('network-connection', get_event_with_network_connection_object,
             ports, ()),
            ('network-socket', get_event_with_network_socket_object,
             ports, ()),
            ('ip-port', get_event_with_ip_port_object, ports,
             (('port', 'src-port', '8080'),)),
            ('netflow', get_event_with_netflow_object,
             {**ports,
              'byte-count': ('src_byte_count', 'byte_count'),
              'packet-count': ('src_packets', 'packet_count')},
             (('size-in-bytes', 'byte-count', '1234'),
              ('counter', 'packet-count', '12')))
        )
        for name, fixture, features, extra in cases:
            for value in self._NON_CANONICAL_VALIDATED:
                with self.subTest(name=name, value=value):
                    event = fixture()
                    misp_object = self._spell_object_relations(
                        event, name, {}, *extra
                    )
                    for attribute in misp_object['Attribute']:
                        if attribute['object_relation'] in features:
                            attribute['value'] = value
                    self.assertEqual(
                        self._parse_non_canonical(event),
                        [
                            self._non_canonical_number_warning(
                                relation, value,
                                self._object_record(misp_object)
                            ) for relation in features
                        ]
                    )
                    network_traffic = self._record_observables()[
                        f"network-traffic--{misp_object['uuid']}"
                    ]
                    for feature, property_name in features.values():
                        self.assertNotIn(feature, network_traffic)
                        self.assertEqual(
                            self._misp_extension(network_traffic)[property_name],
                            value
                        )
            with self.subTest(name=name, value='31'):
                event = fixture()
                misp_object = self._spell_object_relations(
                    event, name, {}, *extra
                )
                for attribute in misp_object['Attribute']:
                    if attribute['object_relation'] in features:
                        attribute['value'] = '31'
                self.assertEqual(self._parse_non_canonical(event), [])
                network_traffic = self._record_observables()[
                    f"network-traffic--{misp_object['uuid']}"
                ]
                for feature, _ in features.values():
                    self.assertEqual(network_traffic[feature], 31)

    def _test_event_with_netflow_object_non_canonical_AS_numbers(self):
        # The number of an autonomous system an address belongs to goes to
        # the network traffic as a custom property, with no autonomous
        # system; the pattern still compares it as MISP spelled it
        relations = ('src-as', 'dst-as')
        for value in self._NON_CANONICAL_VALIDATED:
            for to_ids in (False, True):
                with self.subTest(value=value, to_ids=to_ids):
                    event = get_event_with_netflow_object()
                    misp_object = self._spell_object_relations(
                        event, 'netflow', dict.fromkeys(relations, value)
                    )
                    for attribute in misp_object['Attribute']:
                        attribute['to_ids'] = to_ids
                    self.assertEqual(
                        self._parse_non_canonical(event),
                        [
                            self._non_canonical_number_warning(
                                relation, value,
                                self._object_record(misp_object)
                            ) for relation in relations
                        ]
                    )
                    observables = self._record_observables()
                    self.assertEqual(
                        sorted(observable.type
                               for observable in observables.values()),
                        ['ipv4-addr', 'ipv4-addr', 'network-traffic']
                    )
                    for observable in observables.values():
                        self.assertNotIn('belongs_to_refs', observable)
                    network_traffic = observables[
                        f"network-traffic--{misp_object['uuid']}"
                    ]
                    self.assertEqual(self._misp_extension(network_traffic)['src_as'], value)
                    self.assertEqual(self._misp_extension(network_traffic)['dst_as'], value)
                    patterns = [
                        stix_object.pattern
                        for stix_object in self.parser.stix_objects
                        if stix_object.type == 'indicator'
                    ]
                    if not to_ids:
                        self.assertEqual(patterns, [])
                        continue
                    pattern, = patterns
                    for ref_type in ('src', 'dst'):
                        self.assertIn(
                            f"network-traffic:{ref_type}_ref"
                            f".belongs_to_refs[0].number = '{value}'",
                            pattern
                        )
        with self.subTest(value='007', address=False):
            # With no address to belong to, the number was a custom property
            # already: nothing is warned of
            event = get_event_with_netflow_object()
            misp_object = self._spell_object_relations(
                event, 'netflow', dict.fromkeys(relations, '007')
            )
            misp_object['Attribute'] = [
                attribute for attribute in misp_object['Attribute']
                if attribute['object_relation'] != 'ip-src'
            ]
            self.assertEqual(
                self._parse_non_canonical(event),
                [
                    self._non_canonical_number_warning(
                        'dst-as', '007', self._object_record(misp_object)
                    )
                ]
            )
            network_traffic = self._record_observables()[
                f"network-traffic--{misp_object['uuid']}"
            ]
            self.assertEqual(self._misp_extension(network_traffic)['src_as'], '007')
        with self.subTest(value='31'):
            event = get_event_with_netflow_object()
            misp_object = self._spell_object_relations(
                event, 'netflow', dict.fromkeys(relations, '31')
            )
            self.assertEqual(self._parse_non_canonical(event), [])
            observables = self._record_observables()
            self.assertEqual(
                [observable.number for observable in observables.values()
                 if observable.type == 'autonomous-system'],
                [31, 31]
            )
            self.assertNotIn(
                MISP_PROPERTY_EXTENSION_ID,
                observables[f"network-traffic--{misp_object['uuid']}"].extensions
            )

    def _test_event_with_asn_object_non_canonical_number(self):
        # An autonomous system cannot be built without its number: the
        # object goes out whole as the custom object, with no indicator
        for to_ids in (False, True):
            with self.subTest(to_ids=to_ids):
                event = get_event_with_asn_object()
                misp_object = self._spell_object_relations(
                    event, 'asn', {'asn': 'AS007'}
                )
                misp_object['Attribute'][0]['to_ids'] = to_ids
                self.assertEqual(
                    self._parse_non_canonical(event),
                    [
                        self._non_canonical_number_warning(
                            'asn', '007', self._object_record(misp_object)
                        )
                    ]
                )
                *_, custom = self.parser.stix_objects
                self.assertEqual(
                    [stix_object.type for stix_object in self.parser.stix_objects],
                    ['identity', 'grouping', 'misp-object']
                )
                self.assertIn(
                    ('asn', '007'),
                    [(attribute['object_relation'], attribute['value'])
                     for attribute in custom.attributes]
                )

        event = get_event_with_asn_object()
        misp_object = self._spell_object_relations(event, 'asn', {'asn': 'AS31'})
        self.assertEqual(self._parse_non_canonical(event), [])
        autonomous_system = self._record_observables()[
            f"autonomous-system--{misp_object['uuid']}"
        ]
        self.assertEqual(autonomous_system.number, 31)

    def _test_event_with_asn_object_without_its_number(self):
        # pymisp validation removes the number and warns of it: the object
        # goes out whole as the custom object, with no error
        event = get_event_with_asn_object()
        self._spell_object_relations(event, 'asn', {'asn': 'AS 31'})
        validation, requirement = self._parse_non_canonical(event)
        self.assertIn('Failed validation for AS Attribute', validation)
        self.assertEqual(
            requirement,
            'Missing minimum requirement to build a AutonomousSystem object '
            'from a asn MISP Object.'
        )
        *_, custom = self.parser.stix_objects
        self.assertEqual(
            [stix_object.type for stix_object in self.parser.stix_objects],
            ['identity', 'grouping', 'misp-object']
        )
        self.assertNotIn(
            'asn',
            [attribute['object_relation']
             for attribute in custom.attributes]
        )

    def _test_event_with_number_attributes_non_canonical(self):
        # A custom property on the observable is not read back: the
        # attribute goes out whole as the custom attribute, with no indicator
        for value in self._NON_CANONICAL_VALIDATED:
            with self.subTest(value=value):
                event = get_event_with_port_and_as_attributes()
                spellings = (
                    ('ip-src|port', f'1.2.3.4|{value}'),
                    ('ip-dst|port', f'5.6.7.8|{value}'),
                    ('AS', value), ('hostname|port', f'circl.lu|{value}')
                )
                attributes = event['Event']['Attribute']
                for attribute, (_, spelling) in zip(attributes, spellings):
                    attribute.update({'value': spelling, 'to_ids': True})
                self.assertEqual(
                    self._parse_non_canonical(event),
                    [
                        self._non_canonical_number_warning(
                            attribute['type'], value,
                            f"{attribute['type']} attribute "
                            f"(uuid: {attribute['uuid']})"
                        ) for attribute in attributes
                    ]
                )
                identity, grouping, *custom_attributes = self.parser.stix_objects
                self.assertEqual(
                    [custom.type for custom in custom_attributes],
                    ['misp-attribute'] * 4
                )
                self.assertEqual(
                    [(custom.attribute_type, custom.value)
                     for custom in custom_attributes],
                    list(spellings)
                )
        event = get_event_with_port_and_as_attributes()
        for attribute, spelling in zip(
                event['Event']['Attribute'],
                ('1.2.3.4|31', '5.6.7.8|31', 'AS31', 'circl.lu|31')):
            attribute['value'] = spelling
        self.assertEqual(self._parse_non_canonical(event), [])
        numbers = [
            stix_object[feature] for stix_object in self.parser.stix_objects
            for feature in ('src_port', 'dst_port', 'number')
            if feature in stix_object
        ]
        self.assertEqual(numbers, [31, 31, 31, 31])

    def _test_event_with_asdot_AS_values(self):
        # pymisp validation gives an asdot AS value as the integer it
        # denotes, which the attribute and the objects number natively
        for to_ids in (False, True):
            with self.subTest(to_ids=to_ids):
                event = get_event_with_port_and_as_attributes()
                event['Event']['Attribute'] = [
                    attribute for attribute in event['Event']['Attribute']
                    if attribute['type'] == 'AS'
                ]
                event['Event']['Object'] = [
                    self._spell_object_relations(
                        get_event_with_asn_object(), 'asn', {'asn': 'AS1.2'}
                    ),
                    self._spell_object_relations(
                        get_event_with_netflow_object(), 'netflow',
                        {'src-as': 'AS1.2', 'dst-as': 'AS2.3'}
                    )
                ]
                attributes = [
                    *event['Event']['Attribute'],
                    *(attribute for misp_object in event['Event']['Object']
                      for attribute in misp_object['Attribute'])
                ]
                for attribute in attributes:
                    attribute['to_ids'] = to_ids
                event['Event']['Attribute'][0]['value'] = 'AS1.2'
                self.assertEqual(self._parse_non_canonical(event), [])
                numbers = [
                    stix_object.number
                    for stix_object in self.parser.stix_objects
                    if stix_object.type == 'autonomous-system'
                ]
                self.assertEqual(numbers, [65538, 65538, 65538, 131075])
                patterns = [
                    stix_object.pattern
                    for stix_object in self.parser.stix_objects
                    if stix_object.type == 'indicator'
                ]
                if not to_ids:
                    self.assertEqual(patterns, [])
                    continue
                AS_pattern, asn_pattern, netflow_pattern = patterns
                self.assertEqual(
                    AS_pattern, "[autonomous-system:number = '65538']"
                )
                self.assertIn(
                    "autonomous-system:number = '65538'", asn_pattern
                )
                for ref_type, number in (('src', 65538), ('dst', 131075)):
                    self.assertIn(
                        f"network-traffic:{ref_type}_ref.belongs_to_refs[0]"
                        f".number = '{number}'",
                        netflow_pattern
                    )


class TestSTIX21JSONObjectsExport(TestSTIX21ObjectsExport):
    @classmethod
    def tearDownClass(self):
        objects_documentation = ObjectsDocumentationUpdater(
            'misp_objects_to_stix21',
            self._objects_v21,
            'export'
        )
        objects_documentation.check_export_mapping()
        custom_objects_documentation = ObjectsDocumentationUpdater(
            'misp_custom_objects_to_stix21',
            self._custom_objects_v21,
            'export'
        )
        custom_objects_documentation.check_export_mapping()

    # Only the JSON input path: with a MISPEvent, pymisp resolves the template
    # while the caller builds the event, before misp-stix sees any of it.
    def test_event_with_object_with_invalid_name(self):
        name = '../../../../../../../../planted'
        event = get_event_with_object_with_invalid_name(name)
        self._run_invalid_object_name_tests(event['Event'], name)

    def test_event_with_object_name_traversing_out_of_the_templates(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp_dir:
            traversal = self._plant_template_definition(tmp_dir)
            event = get_event_with_object_with_invalid_name(traversal)
            self._run_invalid_object_name_tests(event['Event'], traversal)

    def test_objects_collection_with_invalid_name(self):
        name = '../../../../../../../../planted'
        event = get_event_with_object_with_invalid_name(name)
        misp_object = event['Event']['Object'][0]
        for argument in (misp_object, {'Object': [misp_object]}):
            parser = MISPtoSTIX21Parser()
            parser.parse_misp_object(argument)
            self._check_invalid_object_name_collection(parser, name)
        parser = MISPtoSTIX21Parser()
        parser.parse_misp_objects([misp_object])
        self._check_invalid_object_name_collection(parser, name)
        self.assertEqual(misp_object['name'], name)

    def test_embedded_indicator_object_galaxy(self):
        event = get_embedded_indicator_object_galaxy()
        self._test_embedded_indicator_object_galaxy(event['Event'])

    def test_embedded_non_indicator_object_galaxy(self):
        event = get_embedded_non_indicator_object_galaxy()
        self._test_embedded_non_indicator_object_galaxy(event['Event'])

    def test_embedded_object_galaxy_with_multiple_clusters(self):
        event = get_embedded_object_galaxy_with_multiple_clusters()
        self._test_embedded_object_galaxy_with_multiple_clusters(event['Event'])

    def test_embedded_observable_object_galaxy(self):
        event = get_embedded_observable_object_galaxy()
        self._test_embedded_observable_object_galaxy(event['Event'])

    def test_event_with_account_indicator_objects(self):
        event = get_event_with_account_objects()
        misp_objects, stix_objects, object_refs, relationships = self._run_indicators_from_objects_tests(event['Event'])
        self._check_account_observable_objects(misp_objects, stix_objects, object_refs)
        self._check_account_indicator_objects(
            misp_objects,
            (stix_object[-1].pattern for stix_object in stix_objects)
        )
        for misp_object, objects, relationship in zip(misp_objects, stix_objects, relationships):
            self._populate_documentation(
                misp_object=misp_object, stix=[*objects, relationship]
            )

    def test_event_with_account_observable_objects(self):
        event = get_event_with_account_objects()
        misp_objects, stix_objects, object_refs = self._run_observables_from_objects_tests(event['Event'])
        self._check_account_observable_objects(misp_objects, stix_objects, object_refs)

    def test_event_with_account_indicator_objects_with_attachment(self):
        event = get_event_with_account_objects_with_attachment()
        misp_objects, stix_objects, object_refs, relationships = self._run_indicators_from_objects_tests(event['Event'])
        self._check_account_with_attachment_observable_objects(misp_objects, stix_objects, object_refs)
        self._check_account_with_attachment_indicator_objects(
            misp_objects,
            (stix_object[-1].pattern for stix_object in stix_objects)
        )
        for misp_object, objects, relationship in zip(misp_objects, stix_objects, relationships):
            self._populate_documentation(
                misp_object=misp_object, stix=[*objects, relationship]
            )

    def test_event_with_account_observable_object_with_attachment(self):
        event = get_event_with_account_objects_with_attachment()
        misp_objects, stix_objects, object_refs = self._run_observables_from_objects_tests(event['Event'])
        self._check_account_with_attachment_observable_objects(misp_objects, stix_objects, object_refs)

    def test_event_with_annotation_object(self):
        event = get_event_with_annotation_object()
        self._test_event_with_annotation_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects,
            stix=self.parser.stix_objects[2:], name='annotation',
            summary='**Note** with references to the annotated objects'
        )

    def test_event_with_annotation_object_without_text(self):
        event = get_event_with_annotation_object_without_text()
        self._test_event_with_annotation_object_without_text(event['Event'])

    def test_event_with_annotation_object_falling_back_keeps_the_event(self):
        event = get_event_with_annotation_object()
        self._test_event_with_annotation_object_falling_back(event['Event'])

    def test_event_with_android_app_indicator_object(self):
        event = get_event_with_android_app_object()
        self._test_event_with_android_app_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_android_app_observable_object(self):
        event = get_event_with_android_app_object()
        self._test_event_with_android_app_observable_object(event['Event'])

    def test_event_with_asn_indicator_object(self):
        event = get_event_with_asn_object()
        self._test_event_with_asn_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_asn_observable_object(self):
        event = get_event_with_asn_object()
        self._test_event_with_asn_observable_object(event['Event'])

    def test_event_with_attack_pattern_object(self):
        event = get_event_with_attack_pattern_object()
        self._test_event_with_attack_pattern_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_course_of_action_object(self):
        event = get_event_with_course_of_action_object()
        self._test_event_with_course_of_action_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_cpe_asset_indicator_object(self):
        event = get_event_with_cpe_asset_object()
        self._test_event_with_cpe_asset_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_cpe_asset_indicator_metacharacter_relation(self):
        self._check_pattern_metacharacter_relations(
            get_event_with_cpe_asset_object, 'software'
        )

    def test_event_with_cpe_asset_observable_object(self):
        event = get_event_with_cpe_asset_object()
        self._test_event_with_cpe_asset_observable_object(event['Event'])

    def test_event_with_credential_indicator_object(self):
        event = get_event_with_credential_object()
        self._test_event_with_credential_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_credential_observable_object(self):
        event = get_event_with_credential_object()
        self._test_event_with_credential_observable_object(event['Event'])

    def test_event_with_custom_objects(self):
        event = get_event_with_custom_objects()
        self._test_event_with_custom_object(event['Event'])
        for misp_object, custom_object in zip(
                self.parser._misp_event.objects,
                self.parser.stix_objects[2:]):
            self._populate_custom_objects_documentation(
                misp_object, custom_object
            )

    def test_event_with_custom_objects_with_first_and_last_seen(self):
        event = get_event_with_custom_objects_with_first_and_last_seen()
        self._test_event_with_custom_objects_with_first_and_last_seen(
            event['Event']
        )

    def test_event_with_artifact_url_indicator_object(self):
        event = get_event_with_artifact_url_object()
        self._test_event_with_artifact_url_indicator_object(event['Event'])

    def test_event_with_artifact_url_observable_object(self):
        event = get_event_with_artifact_url_object()
        self._test_event_with_artifact_url_observable_object(event['Event'])

    def test_event_with_artifact_payload_observable_object(self):
        event = get_event_with_artifact_payload_object()
        self._test_event_with_artifact_payload_observable_object(event['Event'])

    def test_event_with_artifact_payload_indicator_object(self):
        event = get_event_with_artifact_payload_object()
        self._test_event_with_artifact_payload_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_non_conforming_object_relations(self):
        event = get_event_with_non_conforming_object_relations()
        self._test_event_with_non_conforming_object_relations(event['Event'])

    def test_event_with_directory_indicator_object(self):
        event = get_event_with_directory_object()
        self._test_event_with_directory_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_directory_observable_object(self):
        event = get_event_with_directory_object()
        self._test_event_with_directory_observable_object(event['Event'])

    def test_event_with_registry_key_value_indicator_object(self):
        event = get_event_with_registry_key_value_object()
        self._test_event_with_registry_key_value_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_registry_key_value_observable_object(self):
        event = get_event_with_registry_key_value_object()
        self._test_event_with_registry_key_value_observable_object(event['Event'])

    def test_event_with_registry_key_value_custom_observable_object(self):
        event = get_event_with_registry_key_value_object_custom()
        self._test_event_with_registry_key_value_custom_observable_object(
            event['Event']
        )

    def test_event_with_domain_ip_indicator_object(self):
        event = get_event_with_domain_ip_object_custom()
        self._test_event_with_domain_ip_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_domain_ip_observable_object_custom(self):
        event = get_event_with_domain_ip_object_custom()
        self._test_event_with_domain_ip_observable_object_custom(event['Event'])

    def test_event_with_domain_ip_observable_object_standard(self):
        event = get_event_with_domain_ip_object_standard()
        self._test_event_with_domain_ip_observable_object_standard(event['Event'])

    def test_event_with_email_indicator_object(self):
        event = get_event_with_email_object()
        self._test_event_with_email_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_email_observable_object(self):
        event = get_event_with_email_object()
        self._test_event_with_email_observable_object(event['Event'])

    def test_event_with_email_with_display_names_indicator_object(self):
        event = get_event_with_email_with_display_names_object()
        self._test_event_with_email_with_display_names_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:], name='email with display names'
        )

    def test_event_with_email_with_display_names_observable_object(self):
        event = get_event_with_email_with_display_names_object()
        self._test_event_with_email_with_display_names_observable_object(event['Event'])

    def test_event_with_employee_object(self):
        event = get_event_with_employee_object()
        self._test_event_with_employee_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_file_and_pe_indicator_objects(self):
        event = get_event_with_file_and_pe_objects()
        self._test_event_with_file_and_pe_indicator_objects(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects,
            stix=self.parser.stix_objects[2:],
            name='file with references to pe & pe-section(s)',
            summary='File Object with a Windows PE binary extension'
        )

    def test_event_with_file_and_pe_observable_objects(self):
        event = get_event_with_file_and_pe_objects()
        self._test_event_with_file_and_pe_observable_objects(event['Event'])

    def test_event_with_file_indicator_object(self):
        event = get_event_with_file_object_with_artifact()
        self._test_event_with_file_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:],
            summary='File Object (potential references to Artifact & Directory Objects)'
        )

    def test_event_with_file_observable_object(self):
        event = get_event_with_file_object_with_artifact()
        self._test_event_with_file_observable_object(event['Event'])

    def test_event_with_file_indicator_object_escaped_pattern_value(self):
        event = get_event_with_file_object()
        self._add_object_ids_flag(event['Event'])
        file_object = event['Event']['Object'][0]
        filename = next(
            attribute for attribute in file_object['Attribute']
            if attribute['object_relation'] == 'filename'
        )
        filename['value'] = "%USERPROFILE%\\Desktop\\O'Brien\\Styx-Stealer.pdb"
        self.parser.parse_misp_event(event['Event'])
        indicators = self._get_indicators()
        self.assertEqual(len(indicators), 1)
        escaped = filename['value'].replace('\\', '\\\\').replace("'", "\\'")
        self.assertIn(f"file:name = '{escaped}'", indicators[0].pattern)

    def test_event_with_file_indicator_metacharacter_relation(self):
        self._check_pattern_metacharacter_relations(
            get_event_with_file_object, 'file'
        )

    def test_event_with_file_indicator_unquotable_pattern_reported(self):
        self._check_unquotable_pattern_reported(
            get_event_with_file_object, 'file'
        )

    def test_event_with_file_object_invalid_hash_single_error(self):
        # A file object with a `to_ids` flag is built as both observed-data
        # and indicator; an invalid hash must be reported exactly once, with
        # a stable label.
        event = get_event_with_file_object()
        file_object = event['Event']['Object'][0]
        file_object['Attribute'].append(
            {
                'type': 'tlsh', 'object_relation': 'tlsh',
                'value': 'T1' + 'a1b2c3d4e5' * 7, 'to_ids': True
            }
        )
        self.parser.parse_misp_event(event['Event'])
        hash_errors = [
            error for errors in self.parser.errors.values()
            for error in errors if 'Invalid' in error
        ]
        self.assertEqual(
            hash_errors,
            [
                f"Error with the file object (uuid: {file_object['uuid']}): "
                "Invalid TLSH value."
            ]
        )

    def test_event_with_geolocation_object(self):
        event = get_event_with_geolocation_object()
        self._test_event_with_geolocation_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_hashlookup_indicator_object(self):
        event = get_event_with_hashlookup_object()
        self._test_event_with_hashlookup_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_hashlookup_observable_object(self):
        event = get_event_with_hashlookup_object()
        self._test_event_with_hashlookup_observable_object(event['Event'])

    def test_event_with_http_request_indicator_object(self):
        event = get_event_with_http_request_object()
        self._test_event_with_http_request_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_http_request_observable_object(self):
        event = get_event_with_http_request_object()
        self._test_event_with_http_request_observable_object(event['Event'])

    def test_event_with_identity_object(self):
        event = get_event_with_identity_object()
        self._test_event_with_identity_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_image_indicator_object(self):
        event = get_event_with_image_object()
        self._test_event_with_image_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_image_observable_object(self):
        event = get_event_with_image_object()
        self._test_event_with_image_observable_object(event['Event'])

    def test_event_with_intrusion_set_object(self):
        event = get_event_with_intrusion_set_object()
        self._test_event_with_intrusion_set_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_ip_port_indicator_object(self):
        event = get_event_with_ip_port_object()
        self._test_event_with_ip_port_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_ip_port_observable_object(self):
        event = get_event_with_ip_port_object()
        self._test_event_with_ip_port_observable_object(event['Event'])

    def test_event_with_legal_entity_object(self):
        event = get_event_with_legal_entity_object()
        self._test_event_with_legal_entity_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_lnk_indicator_object(self):
        event = get_event_with_lnk_object()
        self._test_event_with_lnk_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_lnk_observable_object(self):
        event = get_event_with_lnk_object()
        self._test_event_with_lnk_observable_object(event['Event'])

    def test_event_with_lnk_indicator_object_escaped_pattern_value(self):
        event = get_event_with_lnk_object()
        self._add_object_ids_flag(event['Event'])
        lnk_object = event['Event']['Object'][0]
        filename = next(
            attribute for attribute in lnk_object['Attribute']
            if attribute['object_relation'] == 'filename'
        )
        filename['value'] = "C:\\Users\\O'Brien\\shortcut.lnk"
        self.parser.parse_misp_event(event['Event'])
        indicators = self._get_indicators()
        self.assertEqual(len(indicators), 1)
        escaped = filename['value'].replace('\\', '\\\\').replace("'", "\\'")
        self.assertIn(f"file:name = '{escaped}'", indicators[0].pattern)

    def test_event_with_mutex_indicator_object(self):
        event = get_event_with_mutex_object()
        self._test_event_with_mutex_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_mutex_observable_object(self):
        event = get_event_with_mutex_object()
        self._test_event_with_mutex_observable_object(event['Event'])

    def test_event_with_netflow_indicator_object(self):
        event = get_event_with_netflow_object()
        self._test_event_with_netflow_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_netflow_observable_object(self):
        event = get_event_with_netflow_object()
        self._test_event_with_netflow_observable_object(event['Event'])

    def test_event_with_network_connection_indicator_object(self):
        event = get_event_with_network_connection_object()
        self._test_event_with_network_connection_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:],
            summary='Network Traffic, IPv4/IPv6 Address & Domain Name Objects'
        )

    def test_event_with_network_connection_observable_object(self):
        event = get_event_with_network_connection_object()
        self._test_event_with_network_connection_observable_object(event['Event'])

    def test_event_with_network_socket_indicator_object(self):
        event = get_event_with_network_socket_object()
        self._test_event_with_network_socket_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:],
            summary='Network Traffic with a socket extension, IPv4/IPv6 Address & Domain Name Objects'
        )

    def test_event_with_network_socket_observable_object(self):
        event = get_event_with_network_socket_object()
        self._test_event_with_network_socket_observable_object(event['Event'])

    def test_event_with_news_agency_object(self):
        event = get_event_with_news_agency_object()
        self._test_event_with_news_agency_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_organisation_object(self):
        event = get_event_with_organization_object()
        self._test_event_with_organisation_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_patterning_language_objects(self):
        event = get_event_with_patterning_language_objects()
        self._test_event_with_patterning_language_objects(event['Event'])
        for misp_object, indicator in zip(self.parser._misp_event.objects, self.parser.stix_objects[-6:]):
            self._populate_documentation(misp_object=misp_object, stix=indicator)

    def test_event_with_pe_and_section_indicator_objects(self):
        event = get_event_with_pe_objects()
        self._test_event_with_pe_and_section_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects,
            stix=self.parser.stix_objects[2:], name='pe & pe-sections',
            summary='Windows PE binary extension within a File Object'
        )

    def test_event_with_pe_and_section_observable_objects(self):
        event = get_event_with_pe_objects()
        self._test_event_with_pe_and_section_observable_object(event['Event'])

    def test_event_with_person_object(self):
        event = get_event_with_person_object()
        self._test_event_with_person_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_process_indicator_object(self):
        event = get_event_with_process_object_v2()
        self._test_event_with_process_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:],
            summary='Process Objects (potential reference to File Objects)'
        )

    def test_event_with_process_observable_object(self):
        event = get_event_with_process_object_v2()
        self._test_event_with_process_observable_object(event['Event'])

    def test_event_with_registry_key_indicator_object(self):
        event = get_event_with_registry_key_object()
        self._test_event_with_registry_key_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_registry_key_observable_object(self):
        event = get_event_with_registry_key_object()
        self._test_event_with_registry_key_observable_object(event['Event'])

    def test_event_with_registry_key_and_values_indicator_object(self):
        event = get_event_with_registry_key_and_values_objects()
        self._test_event_with_registry_key_and_values_indicator_object(
            event['Event']
        )
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects,
            stix=self.parser.stix_objects[2:],
            name='registry-key with references to registry-key-value(s)',
            summary='Registry Key Object referencing multiple '
                    'Registry Key Value Objects'
        )

    def test_event_with_registry_key_and_values_observable_object(self):
        event = get_event_with_registry_key_and_values_objects()
        self._test_event_with_registry_key_and_values_observable_object(
            event['Event']
        )

    def test_event_with_registry_key_and_values_custom_observable_object(self):
        event = get_event_with_registry_key_and_values_objects_custom()
        self._test_event_with_registry_key_and_values_custom_observable_object(
            event['Event']
        )

    def test_event_with_script_objects(self):
        event = get_event_with_script_objects()
        self._test_event_with_script_objects(event['Event'])
        misp_objects = self.parser._misp_event.objects
        self._populate_documentation(
            misp_object=misp_objects[0], stix=self.parser.stix_objects[-2],
            name='Script object where state is "Malicious"'
        )
        self._populate_documentation(
            misp_object=misp_objects[1], stix=self.parser.stix_objects[-1],
            name='Script object where state is not "Malicious"'
        )

    def test_event_with_url_indicator_object(self):
        event = get_event_with_url_object()
        self._test_event_with_url_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_url_observable_object(self):
        event = get_event_with_url_object()
        self._test_event_with_url_observable_object(event['Event'])

    def test_event_with_user_account_indicator_object(self):
        event = get_event_with_user_account_object()
        self._test_event_with_user_account_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_user_account_indicator_metacharacter_relation(self):
        self._check_pattern_metacharacter_relations(
            get_event_with_user_account_object, 'user-account'
        )

    def test_event_with_user_account_observable_object(self):
        event = get_event_with_user_account_object()
        self._test_event_with_user_account_observable_object(event['Event'])

    def test_event_with_vulnerability_object(self):
        event = get_event_with_vulnerability_object()
        self._test_event_with_vulnerability_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_x509_indicator_object(self):
        event = get_event_with_x509_object()
        self._test_event_with_x509_indicator_object(event['Event'])
        self._populate_documentation(
            misp_object=self.parser._misp_event.objects[0],
            stix=self.parser.stix_objects[2:]
        )

    def test_event_with_x509_observable_object(self):
        event = get_event_with_x509_object()
        self._test_event_with_x509_observable_object(event['Event'])

    def test_object_references(self):
        event = get_event_with_object_references()
        self._test_object_references(event['Event'])

    @staticmethod
    def _parser_input(event):
        return event['Event']

    def test_event_with_process_object_non_canonical_pids(self):
        self._test_event_with_process_object_non_canonical_pids()

    def test_event_with_process_object_non_canonical_parent_pid_alone(self):
        self._test_event_with_process_object_non_canonical_parent_pid_alone()

    def test_event_with_process_object_left_with_custom_properties_only(self):
        self._test_event_with_process_object_left_with_custom_properties_only()

    def test_event_with_user_account_object_non_canonical_group_id(self):
        self._test_event_with_user_account_object_non_canonical_group_id()

    def test_event_with_x509_object_non_canonical_exponent(self):
        self._test_event_with_x509_object_non_canonical_exponent()

    def test_event_with_file_objects_non_canonical_sizes(self):
        self._test_event_with_file_objects_non_canonical_sizes()

    def test_event_with_pe_objects_non_canonical_numbers(self):
        self._test_event_with_pe_objects_non_canonical_numbers()

    def test_event_with_pe_section_object_non_canonical_entropy(self):
        self._test_event_with_pe_section_object_non_canonical_entropy()

    def test_event_with_geolocation_object_non_canonical_coordinates(self):
        self._test_event_with_geolocation_object_non_canonical_coordinates()

    def test_event_with_pe_object_falling_back_keeps_its_sections(self):
        self._test_pe_object_falling_back_keeps_its_sections(MISPtoSTIX21Parser)

    def test_event_with_network_objects_non_canonical_numbers(self):
        self._test_event_with_network_objects_non_canonical_numbers()

    def test_event_with_netflow_object_non_canonical_AS_numbers(self):
        self._test_event_with_netflow_object_non_canonical_AS_numbers()

    def test_event_with_asn_object_non_canonical_number(self):
        self._test_event_with_asn_object_non_canonical_number()

    def test_event_with_asn_object_without_its_number(self):
        self._test_event_with_asn_object_without_its_number()

    def test_event_with_number_attributes_non_canonical(self):
        self._test_event_with_number_attributes_non_canonical()

    def test_event_with_asdot_AS_values(self):
        self._test_event_with_asdot_AS_values()

    def test_event_with_repeated_single_value_relations(self):
        self._test_repeated_single_value_relations(MISPtoSTIX21Parser)

    def test_event_with_non_pattern_values_as_given(self):
        self._test_non_pattern_values_as_given(MISPtoSTIX21Parser)

    def test_event_with_netflow_object_with_icmp_type(self):
        self._test_netflow_object_with_icmp_type(MISPtoSTIX21Parser)

    def test_event_with_stix2_pattern_object(self):
        self._test_stix2_pattern_object(MISPtoSTIX21Parser)

    def test_event_with_extension_property_name_collision(self):
        self._test_event_with_extension_property_name_collision()

    def test_event_with_fixed_field_name_collision(self):
        self._test_event_with_fixed_field_name_collision()

    def test_event_with_sparse_nested_rooms(self):
        self._test_event_with_sparse_nested_rooms()

    def test_event_with_nested_room_lists_holding_nothing(self):
        self._test_event_with_nested_room_lists_holding_nothing()

    def test_event_with_nested_room_name_collision(self):
        self._test_event_with_nested_room_name_collision()

    def test_event_with_pe_room_holding_nothing(self):
        self._test_event_with_pe_room_holding_nothing()

    def test_event_with_pe_room_holding_sections_only(self):
        self._test_event_with_pe_room_holding_sections_only()

    def test_event_with_registry_value_holding_misp_values_only(self):
        self._test_event_with_registry_value_holding_misp_values_only()

    def test_event_with_registry_key_object_second_data(self):
        self._test_event_with_registry_key_object_second_data()

    def test_event_with_malware_sample_invalid_md5(self):
        self._test_event_with_malware_sample_invalid_md5()

    def test_event_with_objects_left_without_attributes(self):
        self._test_event_with_objects_left_without_attributes()

    def test_event_with_misp_values_compared_through_a_list(self):
        self._test_event_with_misp_values_compared_through_a_list()

    def test_event_with_misp_value_pattern_paths(self):
        self._test_event_with_misp_value_pattern_paths()


class TestSTIX21MISPObjectsExport(TestSTIX21ObjectsExport):
    def test_embedded_indicator_object_galaxy(self):
        event = get_embedded_indicator_object_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_embedded_indicator_object_galaxy(misp_event)

    def test_embedded_non_indicator_object_galaxy(self):
        event = get_embedded_non_indicator_object_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_embedded_non_indicator_object_galaxy(misp_event)

    def test_embedded_object_galaxy_with_multiple_clusters(self):
        event = get_embedded_object_galaxy_with_multiple_clusters()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_embedded_object_galaxy_with_multiple_clusters(misp_event)

    def test_embedded_observable_object_galaxy(self):
        event = get_embedded_observable_object_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_embedded_observable_object_galaxy(misp_event)

    def test_event_with_account_indicator_objects(self):
        event = get_event_with_account_objects()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        misp_objects, stix_objects, object_refs, _ = self._run_indicators_from_objects_tests(misp_event)
        self._check_account_observable_objects(misp_objects, stix_objects, object_refs)
        self._check_account_indicator_objects(
            misp_objects,
            (stix_object[-1].pattern for stix_object in stix_objects)
        )

    def test_event_with_account_observable_objects(self):
        event = get_event_with_account_objects()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        misp_objects, observables, object_refs = self._run_observables_from_objects_tests(misp_event)
        self._check_account_observable_objects(misp_objects, observables, object_refs)

    def test_event_with_account_indicator_objects_with_attachment(self):
        event = get_event_with_account_objects_with_attachment()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        misp_objects, stix_objects, object_refs, _ = self._run_indicators_from_objects_tests(misp_event)
        self._check_account_with_attachment_observable_objects(misp_objects, stix_objects, object_refs)
        self._check_account_with_attachment_indicator_objects(
            misp_objects,
            (stix_object[-1].pattern for stix_object in stix_objects)
        )

    def test_event_with_account_observable_object_with_attachment(self):
        event = get_event_with_account_objects_with_attachment()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        misp_objects, observables, object_refs = self._run_observables_from_objects_tests(misp_event)
        self._check_account_with_attachment_observable_objects(misp_objects, observables, object_refs)

    def test_event_with_annotation_object(self):
        event = get_event_with_annotation_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_annotation_object(misp_event)

    def test_event_with_annotation_object_falling_back_keeps_the_event(self):
        event = get_event_with_annotation_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_annotation_object_falling_back(misp_event)

    def test_event_with_android_app_indicator_object(self):
        event = get_event_with_android_app_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_android_app_indicator_object(misp_event)

    def test_event_with_android_app_observable_object(self):
        event = get_event_with_android_app_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_android_app_observable_object(misp_event)

    def test_event_with_asn_indicator_object(self):
        event = get_event_with_asn_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_asn_indicator_object(misp_event)

    def test_event_with_asn_observable_object(self):
        event = get_event_with_asn_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_asn_observable_object(misp_event)

    def test_event_with_attack_pattern_object(self):
        event = get_event_with_attack_pattern_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_attack_pattern_object(misp_event)

    def test_event_with_course_of_action_object(self):
        event = get_event_with_course_of_action_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_course_of_action_object(misp_event)

    def test_event_with_cpe_asset_indicator_object(self):
        event = get_event_with_cpe_asset_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_cpe_asset_indicator_object(misp_event)

    def test_event_with_cpe_asset_observable_object(self):
        event = get_event_with_cpe_asset_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_cpe_asset_observable_object(misp_event)

    def test_event_with_credential_indicator_object(self):
        event = get_event_with_credential_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_credential_indicator_object(misp_event)

    def test_event_with_credential_observable_object(self):
        event = get_event_with_credential_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_credential_observable_object(misp_event)

    def test_event_with_custom_objects(self):
        event = get_event_with_custom_objects()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_custom_object(misp_event)

    def test_event_with_custom_objects_with_first_and_last_seen(self):
        event = get_event_with_custom_objects_with_first_and_last_seen()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_custom_objects_with_first_and_last_seen(
            misp_event
        )

    def test_event_with_artifact_url_indicator_object(self):
        event = get_event_with_artifact_url_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_artifact_url_indicator_object(misp_event)

    def test_event_with_artifact_url_observable_object(self):
        event = get_event_with_artifact_url_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_artifact_url_observable_object(misp_event)

    def test_event_with_artifact_payload_observable_object(self):
        event = get_event_with_artifact_payload_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_artifact_payload_observable_object(misp_event)

    def test_event_with_artifact_payload_indicator_object(self):
        event = get_event_with_artifact_payload_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_artifact_payload_indicator_object(misp_event)

    def test_event_with_non_conforming_object_relations(self):
        event = get_event_with_non_conforming_object_relations()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_non_conforming_object_relations(misp_event)

    def test_event_with_directory_indicator_object(self):
        event = get_event_with_directory_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_directory_indicator_object(misp_event)

    def test_event_with_directory_observable_object(self):
        event = get_event_with_directory_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_directory_observable_object(misp_event)

    def test_event_with_registry_key_value_indicator_object(self):
        event = get_event_with_registry_key_value_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_registry_key_value_indicator_object(misp_event)

    def test_event_with_registry_key_value_observable_object(self):
        event = get_event_with_registry_key_value_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_registry_key_value_observable_object(misp_event)

    def test_event_with_registry_key_value_custom_observable_object(self):
        event = get_event_with_registry_key_value_object_custom()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_registry_key_value_custom_observable_object(
            misp_event
        )

    def test_event_with_domain_ip_indicator_object(self):
        event = get_event_with_domain_ip_object_custom()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_domain_ip_indicator_object(misp_event)

    def test_event_with_domain_ip_observable_object_custom(self):
        event = get_event_with_domain_ip_object_custom()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_domain_ip_observable_object_custom(misp_event)

    def test_event_with_domain_ip_observable_object_standard(self):
        event = get_event_with_domain_ip_object_standard()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_domain_ip_observable_object_standard(misp_event)

    def test_event_with_email_indicator_object(self):
        event = get_event_with_email_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_indicator_object(misp_event)

    def test_event_with_email_observable_object(self):
        event = get_event_with_email_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_observable_object(misp_event)

    def test_event_with_email_with_display_names_indicator_object(self):
        event = get_event_with_email_with_display_names_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_with_display_names_indicator_object(misp_event)

    def test_event_with_email_with_display_names_observable_object(self):
        event = get_event_with_email_with_display_names_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_email_with_display_names_observable_object(misp_event)

    def test_event_with_employee_object(self):
        event = get_event_with_employee_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_employee_object(misp_event)

    def test_event_with_file_and_pe_indicator_objects(self):
        event = get_event_with_file_and_pe_objects()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_file_and_pe_indicator_objects(misp_event)

    def test_event_with_file_and_pe_observable_objects(self):
        event = get_event_with_file_and_pe_objects()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_file_and_pe_observable_objects(misp_event)

    def test_event_with_file_indicator_object(self):
        event = get_event_with_file_object_with_artifact()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_file_indicator_object(misp_event)

    def test_event_with_file_observable_object(self):
        event = get_event_with_file_object_with_artifact()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_file_observable_object(misp_event)

    def test_event_with_file_observable_object_attachment_only(self):
        event = get_event_with_file_object_with_attachment_only()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_file_observable_object_attachment_only(
            misp_event
        )

    def test_event_with_geolocation_object(self):
        event = get_event_with_geolocation_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_geolocation_object(misp_event)

    def test_event_with_hashlookup_indicator_object(self):
        event = get_event_with_hashlookup_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_hashlookup_indicator_object(misp_event)

    def test_event_with_hashlookup_observable_object(self):
        event = get_event_with_hashlookup_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_hashlookup_observable_object(misp_event)

    def test_event_with_http_request_indicator_object(self):
        event = get_event_with_http_request_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_http_request_indicator_object(misp_event)

    def test_event_with_http_request_observable_object(self):
        event = get_event_with_http_request_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_http_request_observable_object(misp_event)

    def test_event_with_identity_object(self):
        event = get_event_with_identity_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_identity_object(misp_event)

    def test_event_with_image_indicator_object(self):
        event = get_event_with_image_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_image_indicator_object(misp_event)

    def test_event_with_image_observable_object(self):
        event = get_event_with_image_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_image_observable_object(misp_event)

    def test_event_with_intrusion_set_object(self):
        event = get_event_with_intrusion_set_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_intrusion_set_object(misp_event)

    def test_event_with_ip_port_indicator_object(self):
        event = get_event_with_ip_port_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_ip_port_indicator_object(misp_event)

    def test_event_with_ip_port_observable_object(self):
        event = get_event_with_ip_port_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_ip_port_observable_object(misp_event)

    def test_event_with_legal_entity_object(self):
        event = get_event_with_legal_entity_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_legal_entity_object(misp_event)

    def test_event_with_lnk_indicator_object(self):
        event = get_event_with_lnk_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_lnk_indicator_object(misp_event)

    def test_event_with_lnk_observable_object(self):
        event = get_event_with_lnk_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_lnk_observable_object(misp_event)

    def test_event_with_mutex_indicator_object(self):
        event = get_event_with_mutex_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_mutex_indicator_object(misp_event)

    def test_event_with_mutex_observable_object(self):
        event = get_event_with_mutex_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_mutex_observable_object(misp_event)

    def test_event_with_netflow_indicator_object(self):
        event = get_event_with_netflow_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_netflow_indicator_object(misp_event)

    def test_event_with_netflow_observable_object(self):
        event = get_event_with_netflow_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_netflow_observable_object(misp_event)

    def test_event_with_network_connection_indicator_object(self):
        event = get_event_with_network_connection_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_network_connection_indicator_object(misp_event)

    def test_event_with_network_connection_observable_object(self):
        event = get_event_with_network_connection_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_network_connection_observable_object(misp_event)

    def test_event_with_network_socket_indicator_object(self):
        event = get_event_with_network_socket_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_network_socket_indicator_object(misp_event)

    def test_event_with_network_socket_observable_object(self):
        event = get_event_with_network_socket_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_network_socket_observable_object(misp_event)

    def test_event_with_news_agency_object(self):
        event = get_event_with_news_agency_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_news_agency_object(misp_event)

    def test_event_with_organisation_object(self):
        event = get_event_with_organization_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_organisation_object(misp_event)

    def test_event_with_patterning_language_objects(self):
        event = get_event_with_patterning_language_objects()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_patterning_language_objects(misp_event)

    def test_event_with_pe_and_section_indicator_objects(self):
        event = get_event_with_pe_objects()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_pe_and_section_indicator_object(misp_event)

    def test_event_with_pe_and_section_observable_objects(self):
        event = get_event_with_pe_objects()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_pe_and_section_observable_object(misp_event)

    def test_event_with_person_object(self):
        event = get_event_with_person_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_person_object(misp_event)

    def test_event_with_process_indicator_object(self):
        event = get_event_with_process_object_v2()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_process_indicator_object(misp_event)

    def test_event_with_process_observable_object(self):
        event = get_event_with_process_object_v2()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_process_observable_object(misp_event)

    def test_event_with_registry_key_indicator_object(self):
        event = get_event_with_registry_key_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_registry_key_indicator_object(misp_event)

    def test_event_with_registry_key_observable_object(self):
        event = get_event_with_registry_key_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_registry_key_observable_object(misp_event)

    def test_event_with_registry_key_and_values_indicator_object(self):
        event = get_event_with_registry_key_and_values_objects()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_registry_key_and_values_indicator_object(
            misp_event
        )

    def test_event_with_registry_key_and_values_observable_object(self):
        event = get_event_with_registry_key_and_values_objects()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_registry_key_and_values_observable_object(
            misp_event
        )

    def test_event_with_registry_key_and_values_custom_observable_object(self):
        event = get_event_with_registry_key_and_values_objects_custom()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_registry_key_and_values_custom_observable_object(
            misp_event
        )

    def test_event_with_script_objects(self):
        event = get_event_with_script_objects()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_script_objects(misp_event)

    def test_event_with_url_indicator_object(self):
        event = get_event_with_url_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_url_indicator_object(misp_event)

    def test_event_with_url_observable_object(self):
        event = get_event_with_url_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_url_observable_object(misp_event)

    def test_event_with_user_account_indicator_object(self):
        event = get_event_with_user_account_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_user_account_indicator_object(misp_event)

    def test_event_with_user_account_observable_object(self):
        event = get_event_with_user_account_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_user_account_observable_object(misp_event)

    def test_event_with_vulnerability_object(self):
        event = get_event_with_vulnerability_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_vulnerability_object(misp_event)

    def test_event_with_x509_indicator_object(self):
        event = get_event_with_x509_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_x509_indicator_object(misp_event)

    def test_event_with_x509_observable_object(self):
        event = get_event_with_x509_object()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_x509_observable_object(misp_event)

    def test_object_references(self):
        event = get_event_with_object_references()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_object_references(misp_event)

    @staticmethod
    def _parser_input(event):
        # pymisp pops the keys it loads: the test keeps reading the event
        misp_event = MISPEvent()
        misp_event.from_dict(**deepcopy(event))
        return misp_event

    def test_event_with_process_object_non_canonical_pids(self):
        self._test_event_with_process_object_non_canonical_pids()

    def test_event_with_process_object_non_canonical_parent_pid_alone(self):
        self._test_event_with_process_object_non_canonical_parent_pid_alone()

    def test_event_with_process_object_left_with_custom_properties_only(self):
        self._test_event_with_process_object_left_with_custom_properties_only()

    def test_event_with_user_account_object_non_canonical_group_id(self):
        self._test_event_with_user_account_object_non_canonical_group_id()

    def test_event_with_x509_object_non_canonical_exponent(self):
        self._test_event_with_x509_object_non_canonical_exponent()

    def test_event_with_file_objects_non_canonical_sizes(self):
        self._test_event_with_file_objects_non_canonical_sizes()

    def test_event_with_pe_objects_non_canonical_numbers(self):
        self._test_event_with_pe_objects_non_canonical_numbers()

    def test_event_with_pe_section_object_non_canonical_entropy(self):
        self._test_event_with_pe_section_object_non_canonical_entropy()

    def test_event_with_geolocation_object_non_canonical_coordinates(self):
        self._test_event_with_geolocation_object_non_canonical_coordinates()

    def test_event_with_pe_object_falling_back_keeps_its_sections(self):
        self._test_pe_object_falling_back_keeps_its_sections(MISPtoSTIX21Parser)

    def test_event_with_network_objects_non_canonical_numbers(self):
        self._test_event_with_network_objects_non_canonical_numbers()

    def test_event_with_netflow_object_non_canonical_AS_numbers(self):
        self._test_event_with_netflow_object_non_canonical_AS_numbers()

    def test_event_with_asn_object_non_canonical_number(self):
        self._test_event_with_asn_object_non_canonical_number()

    def test_event_with_asn_object_without_its_number(self):
        self._test_event_with_asn_object_without_its_number()

    def test_event_with_number_attributes_non_canonical(self):
        self._test_event_with_number_attributes_non_canonical()

    def test_event_with_asdot_AS_values(self):
        self._test_event_with_asdot_AS_values()

    def test_event_with_repeated_single_value_relations(self):
        self._test_repeated_single_value_relations(MISPtoSTIX21Parser)

    def test_event_with_non_pattern_values_as_given(self):
        self._test_non_pattern_values_as_given(MISPtoSTIX21Parser)

    def test_event_with_netflow_object_with_icmp_type(self):
        self._test_netflow_object_with_icmp_type(MISPtoSTIX21Parser)

    def test_event_with_stix2_pattern_object(self):
        self._test_stix2_pattern_object(MISPtoSTIX21Parser)

    def test_event_with_extension_property_name_collision(self):
        self._test_event_with_extension_property_name_collision()

    def test_event_with_fixed_field_name_collision(self):
        self._test_event_with_fixed_field_name_collision()

    def test_event_with_sparse_nested_rooms(self):
        self._test_event_with_sparse_nested_rooms()

    def test_event_with_nested_room_lists_holding_nothing(self):
        self._test_event_with_nested_room_lists_holding_nothing()

    def test_event_with_nested_room_name_collision(self):
        self._test_event_with_nested_room_name_collision()

    def test_event_with_pe_room_holding_nothing(self):
        self._test_event_with_pe_room_holding_nothing()

    def test_event_with_pe_room_holding_sections_only(self):
        self._test_event_with_pe_room_holding_sections_only()

    def test_event_with_registry_value_holding_misp_values_only(self):
        self._test_event_with_registry_value_holding_misp_values_only()

    def test_event_with_registry_key_object_second_data(self):
        self._test_event_with_registry_key_object_second_data()

    def test_event_with_malware_sample_invalid_md5(self):
        self._test_event_with_malware_sample_invalid_md5()

    def test_event_with_objects_left_without_attributes(self):
        self._test_event_with_objects_left_without_attributes()

    def test_event_with_misp_values_compared_through_a_list(self):
        self._test_event_with_misp_values_compared_through_a_list()

    def test_event_with_misp_value_pattern_paths(self):
        self._test_event_with_misp_value_pattern_paths()


class TestSTIX21GalaxiesExport(TestSTIX21GenericExport):
    def _check_attack_pattern_meta_fields(self, stix_object, meta):
        super()._check_attack_pattern_meta_fields(stix_object, meta)
        if meta.get('synonyms') is not None:
            self.assertEqual(stix_object.aliases, meta['synonyms'])

    def _check_location_meta_fields(self, stix_object, meta):
        for key, value in meta.items():
            self.assertEqual(getattr(stix_object, key), value)

    def _check_malware_meta_fields(self, stix_object, meta):
        super()._check_malware_meta_fields(stix_object, meta)
        # Custom Malware Galaxy Cluster fields
        if meta.get('architecture_execution_env') is not None:
            self.assertEqual(
                stix_object.architecture_execution_env,
                meta['architecture_execution_env']
            )
        if meta.get('capabilities') is not None:
            self.assertEqual(
                stix_object.capabilities, meta['capabilities']
            )
        if meta.get('implementation_languages') is not None:
            self.assertEqual(
                stix_object.implementation_languages,
                meta['implementation_languages']
            )
        if meta.get('is_family') is not None:
            self.assertEqual(stix_object.is_family, meta['is_family'])
        if meta.get('malware_types') is not None:
            self.assertEqual(stix_object.malware_types, meta['malware_types'])
        elif meta.get('labels') is not None:
            self.assertEqual(stix_object.malware_types, meta['labels'])

    def _check_threat_actor_meta_fields(self, stix_object, meta):
        super()._check_threat_actor_meta_fields(stix_object, meta)
        if meta.get('threat_actor_types') is not None:
            self.assertEqual(
                stix_object.threat_actor_types, meta['threat_actor_types']
            )
        elif meta.get('labels') is not None:
            self.assertEqual(stix_object.threat_actor_types, meta['labels'])

    def _check_tool_meta_fields(self, stix_object, meta):
        super()._check_tool_meta_fields(stix_object, meta)
        if meta.get('tool_types') is not None:
            self.assertEqual(stix_object.tool_types, meta['tool_types'])
        elif meta.get('labels') is not None:
            self.assertEqual(stix_object.tool_types, meta['labels'])

    def _run_galaxy_tests(self, event, timestamp):
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, stix_object = stix_objects
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_ref = self._check_grouping_features(grouping, identity_id)[0]
        self.assertEqual(stix_object.id, object_ref)
        return stix_object

    def _test_event_with_attack_pattern_galaxy(self, event):
        galaxy = event['Galaxy'][0]
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        attack_pattern = self._run_galaxy_tests(event, timestamp)
        self.assertEqual(attack_pattern.type, 'attack-pattern')
        self._check_galaxy_features(attack_pattern, galaxy, timestamp)

    def _test_event_with_campaign_galaxy(self, event):
        galaxy = event['Galaxy'][0]
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        campaign = self._run_galaxy_tests(event, timestamp)
        self.assertEqual(campaign.type, 'campaign')
        self._check_galaxy_features(campaign, galaxy, timestamp)

    def _ids_labelled_with(self, label: str) -> list:
        return [
            stix_object.id for stix_object in self.parser.stix_objects
            if label in stix_object.get('labels', [])
        ]

    def _test_event_with_cluster_tag_names_by_uuid(self, event):
        # The tag of a galaxy cluster labels its own STIX object, never a
        # record carrying it. The Grouping listing the cluster would say the
        # event holds it only if none of its records did: the event's tag
        # labels the Grouping as well
        cluster = event['Galaxy'][0]['GalaxyCluster'][0]
        self.parser.parse_misp_event(event)
        self.assertEqual(
            self._ids_labelled_with(cluster['tag_name']),
            [f"grouping--{event['uuid']}", f"threat-actor--{cluster['uuid']}"]
        )

    def _test_event_with_a_cluster_tag_name_by_uuid_on_one_side(self, event):
        # A cluster on the event alone, which the Grouping lists, or on the
        # records alone, which relate to it: the structure says who holds it,
        # and its tag labels its own STIX object only
        cluster_uuid = '11e17436-6ede-4733-8547-4ce0254ea19e'
        self.parser.parse_misp_event(event)
        self.assertEqual(
            self._ids_labelled_with(f'misp-galaxy:threat-actor="{cluster_uuid}"'),
            [f'threat-actor--{cluster_uuid}']
        )

    def _test_event_with_unmapped_cluster_tag_names_by_uuid(self, event):
        cluster = event['Galaxy'][0]['GalaxyCluster'][0]
        self.parser.parse_misp_event(event)
        self.assertEqual(
            self._ids_labelled_with(cluster['tag_name']),
            [
                f"grouping--{event['uuid']}",
                f"misp-galaxy-cluster--{cluster['uuid']}"
            ]
        )

    def _test_events_sharing_a_cluster_tag_name_by_uuid(self, shared, other):
        # One cluster object serves both events: only the Grouping of the
        # event holding the cluster its records hold carries its tag
        cluster = shared['Galaxy'][0]['GalaxyCluster'][0]
        for event in (shared, other):
            self.parser.parse_misp_event(event)
        self.assertCountEqual(
            self._ids_labelled_with(cluster['tag_name']),
            [f"grouping--{shared['uuid']}", f"threat-actor--{cluster['uuid']}"]
        )

    def _test_event_with_cluster_tags_on_a_pair_attribute(self, event):
        # The Indicator of an Indicator and Observed Data pair reaches the
        # attribute's galaxy clusters through the Observed Data it is based
        # on: it keeps the attribute's other tags, with no cluster tag as a
        # label and no relationship of its own to a cluster
        self.parser.parse_misp_event(event)
        stix_objects = self.parser.stix_objects
        indicator, = (
            stix_object for stix_object in stix_objects
            if stix_object.type == 'indicator'
        )
        self.assertEqual(
            [label for label in indicator.labels
             if label.startswith('misp-galaxy:')],
            []
        )
        self.assertIn(
            'admiralty-scale:source-reliability="a"', indicator.labels
        )
        self.assertEqual(
            indicator.object_marking_refs,
            ['marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9']
        )
        observed_data_id = 'observed-data--91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f'
        self.assertEqual(
            [(stix_object.source_ref, stix_object.target_ref)
             for stix_object in stix_objects
             if stix_object.type == 'relationship'],
            [
                (observed_data_id,
                 'threat-actor--11e17436-6ede-4733-8547-4ce0254ea19e'),
                (observed_data_id,
                 'malware--b8eb28e4-48a6-40ae-951a-328714f75eda'),
                (observed_data_id,
                 'misp-galaxy-cluster--24430dc6-9c27-4b3c-a5e7-6dda478fffa0'),
                (indicator.id, observed_data_id)
            ]
        )

    def _test_event_with_cluster_tags_of_an_unmapped_galaxy(self, event):
        # A cluster of a galaxy type with no STIX mapping goes out as a custom
        # galaxy cluster the Grouping references: its tag labels that object
        # only, and the Grouping keeps the event's other tags
        self.parser.parse_misp_event(event)
        stix_objects = self.parser.stix_objects
        grouping, = (
            stix_object for stix_object in stix_objects
            if stix_object.type == 'grouping'
        )
        self.assertIn(
            'admiralty-scale:source-reliability="a"', grouping.labels
        )
        for cluster in event['Galaxy'][0]['GalaxyCluster']:
            custom_id = f"misp-galaxy-cluster--{cluster['uuid']}"
            self.assertIn(custom_id, grouping.object_refs)
            self.assertEqual(
                [stix_object.id for stix_object in stix_objects
                 if cluster['tag_name'] in stix_object.get('labels', [])],
                [custom_id]
            )

    def _test_event_with_course_of_action_galaxy(self, event):
        galaxy = event['Galaxy'][0]
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        course_of_action = self._run_galaxy_tests(event, timestamp)
        self.assertEqual(course_of_action.type, 'course-of-action')
        self._check_galaxy_features(course_of_action, galaxy, timestamp)

    def _test_event_with_custom_galaxy(self, event):
        galaxy = event['Galaxy'][0]
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        custom_galaxy = self._run_galaxy_tests(event, timestamp)
        self._check_custom_galaxy_features(custom_galaxy, galaxy, timestamp)

    def _test_event_with_intrusion_set_galaxy(self, event):
        galaxy = event['Galaxy'][0]
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        intrusion_set = self._run_galaxy_tests(event, timestamp)
        self.assertEqual(intrusion_set.type, 'intrusion-set')
        self._check_galaxy_features(intrusion_set, galaxy, timestamp)

    def _test_event_with_location_galaxies(self, event):
        country, region = event['Galaxy']
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        orgc = event['Orgc']
        self.parser.parse_misp_event(event)
        stix_objects = self._strip_misp_extensions()
        self._check_spec_versions(stix_objects)
        identity, grouping, location1, location2 = stix_objects
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        location1_ref, location2_ref = self._check_grouping_features(
            grouping, identity_id
        )
        self.assertEqual(location1.id, location1_ref)
        self.assertEqual(location2.id, location2_ref)
        self._assert_multiple_equal(
            location1.type,
            location2.type,
            'location'
        )
        cluster = country['GalaxyCluster'][0]
        self.assertEqual(location1.id, f"{location1.type}--{cluster['uuid']}")
        self.assertEqual(location1.created, timestamp)
        self.assertEqual(location1.modified, timestamp)
        self.assertEqual(location1.name, cluster['description'])
        self.assertEqual(
            location1.description,
            f"{country['description']} | {cluster['value']}"
        )
        self.assertEqual(location1.labels[0], f'misp:galaxy-name="{country["name"]}"')
        self.assertEqual(location1.labels[1], f'misp:galaxy-type="{country["type"]}"')
        self.assertEqual(location1.labels[2], f'misp:galaxy-uuid="{country["uuid"]}"')
        # The country cluster's meta keys are CamelCase (`Capital`, `ISO3`),
        # which the extension property name rule folds to lowercase.
        # `country` maps to an SDO in 2.1 only, so this is the one galaxy
        # whose keys the fold changes here and not in 2.0: the channel carries
        # all 8, and `tld` - which the fold leaves alone - stays out of it.
        extension = self._misp_extension(location1)
        for key, name in _COUNTRY_META_PROPERTY_NAMES.items():
            self.assertEqual(extension[name], cluster['meta'][key])
        self.assertEqual(extension['tld'], cluster['meta']['tld'])
        self.assertNotIn('Capital', extension)
        self._check_extension_property_names(location1)
        self._check_original_names(
            location1,
            {name: key for key, name in _COUNTRY_META_PROPERTY_NAMES.items()}
        )
        cluster = region['GalaxyCluster'][0]
        self.assertEqual(location2.id, f"{location2.type}--{cluster['uuid']}")
        self.assertEqual(location2.created, timestamp)
        self.assertEqual(location2.modified, timestamp)
        region_value = cluster['value'].split(' - ')[-1]
        self.assertEqual(location2.name, region_value)
        self.assertEqual(
            location2.description, f"{region['description']} | {cluster['description']}"
        )
        self.assertEqual(location2.labels[0], f'misp:galaxy-name="{region["name"]}"')
        self.assertEqual(location2.labels[1], f'misp:galaxy-type="{region["type"]}"')
        self.assertEqual(location2.labels[2], f'misp:galaxy-uuid="{region["uuid"]}"')
        extension = self._misp_extension(location2)
        for key, values in cluster['meta'].items():
            self.assertEqual(extension[key], values)
        self._check_original_names(location2, {})
        self.assertEqual(location2.region, region_value.lower().replace(' ', '-'))

    def _test_event_with_location_galaxy(self, event):
        galaxy = event['Galaxy'][0]
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        location = self._run_galaxy_tests(event, timestamp)
        self.assertEqual(location.type, 'location')
        self._check_galaxy_features(location, galaxy, timestamp)

    def _test_event_with_malware_galaxy(self, event):
        galaxy = event['Galaxy'][0]
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        malware = self._run_galaxy_tests(event, timestamp)
        self.assertEqual(malware.type, 'malware')
        self._check_galaxy_features(malware, galaxy, timestamp)

    def _test_event_with_region_galaxy_without_description(self, event):
        # A region cluster goes out as a Location, which reads the cluster
        # description. Without one, that galaxy alone is lost, with an Error,
        # and its tag goes out as a label
        cluster = event['Galaxy'][0]['GalaxyCluster'][0]
        self.parser.parse_misp_event(event)
        errors = self.parser.errors[event['uuid']]
        self.assertEqual(len(errors), 1)
        self.assertTrue(
            errors[0].startswith('Error with the region galaxy in event:')
        )
        _, grouping, *stix_objects = self.parser.stix_objects
        self.assertEqual(grouping.type, 'grouping')
        self.assertIn(
            f'misp-galaxy:region="{cluster["value"]}"', grouping.labels
        )
        self.assertFalse(
            any(cluster['uuid'] in stix_object.id
                for stix_object in stix_objects)
        )

    def _test_event_with_sector_galaxy(self, event):
        galaxy = event['Galaxy'][0]
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        identity = self._run_galaxy_tests(event, timestamp)
        self.assertEqual(identity.type, 'identity')
        self.assertEqual(identity.identity_class, 'class')
        self._check_galaxy_features(identity, galaxy, timestamp)

    def _test_attributes_collection_with_sector_galaxy(self, attributes):
        cluster = attributes['Galaxy'][0]['GalaxyCluster'][0]
        self.parser.parse_misp_attributes(attributes)
        self.assertIsNotNone(self.parser.bundle)
        identity = next(
            stix_object for stix_object in self.parser.stix_objects
            if stix_object.id == f"identity--{cluster['uuid']}"
        )
        self.assertEqual(identity.type, 'identity')
        self.assertEqual(identity.identity_class, 'class')
        self.assertEqual(identity.name, cluster['value'])

    def _test_attributes_collection_with_meta_less_acs_marking(self, attributes):
        galaxy = attributes['Galaxy'][0]
        cluster = galaxy['GalaxyCluster'][0]
        self.assertNotIn('meta', cluster)
        self.parser.parse_misp_attributes(attributes)
        self.assertIsNotNone(self.parser.bundle)
        marking = next(
            stix_object for stix_object in self.parser.stix_objects
            if stix_object.id == f"marking-definition--{cluster['uuid']}"
        )
        self.assertEqual(marking.type, 'marking-definition')
        self.assertIn(
            f"extension-definition--{galaxy['uuid']}", marking.extensions
        )

    def _test_attribute_with_location_galaxy(self, attribute):
        cluster = attribute['Galaxy'][0]['GalaxyCluster'][0]
        misp_attribute = MISPAttribute()
        misp_attribute.from_dict(**attribute)
        self.parser.parse_misp_attributes([misp_attribute])
        self.assertIsNotNone(self.parser.bundle)
        location = next(
            stix_object for stix_object in self.parser.stix_objects
            if stix_object.id == f"location--{cluster['uuid']}"
        )
        self.assertEqual(location.type, 'location')

    def _test_event_with_stix_acs_marking_galaxy(self, legacy_event, event):
        # The cluster in the STIX Galaxy goes out as the same cluster in the
        # Legacy STIX Galaxy does. The ACS extension is named by its own id,
        # whichever galaxy holds the cluster, and the STIX version stays out
        # of its body: the marking definition carries its own.
        [cluster] = event['Event']['Galaxy'][0]['GalaxyCluster']
        marking_id = f"marking-definition--{cluster['uuid']}"
        legacy_parser = MISPtoSTIX21Parser()
        legacy_parser.parse_misp_event(legacy_event['Event'])
        expected = next(
            stix_object for stix_object in legacy_parser.stix_objects
            if stix_object.id == marking_id
        )
        self.parser.parse_misp_event(event['Event'])
        marking = next(
            stix_object for stix_object in self.parser.stix_objects
            if stix_object.id == marking_id
        )
        content = json.loads(marking.serialize())
        self.assertEqual(
            content['extensions'],
            {_ACS_EXTENSION_ID: {'extension_type': 'property-extension'}}
        )
        # A cluster with no meta gives its marking the time of the export
        expected = json.loads(expected.serialize())
        for marking_content in (content, expected):
            for field in ('created', 'modified'):
                marking_content.pop(field, None)
        self.assertEqual(content, expected)

    def _test_event_with_stix_galaxy(self, legacy_event, event):
        # The cluster in the STIX Galaxy goes out as the same cluster in the
        # Legacy STIX Galaxy does: only its labels differ, naming its own
        # galaxy and carrying its tag, and its STIX version is a MISP value.
        # The tests give it a STIX 2.0 cluster where there is one: the meta
        # reaching the object's own `spec_version` would show.
        event = event['Event']
        legacy_parser = MISPtoSTIX21Parser()
        legacy_parser.parse_misp_event(legacy_event['Event'])
        expected = json.loads(legacy_parser.stix_objects[-1].serialize())
        galaxy = event['Galaxy'][0]
        cluster = galaxy['GalaxyCluster'][0]
        timestamp = self._datetime_from_timestamp(event['timestamp'])
        stix_object = self._run_galaxy_tests(event, timestamp)
        content = json.loads(stix_object.serialize())
        extensions = content['extensions']
        body = extensions[MISP_PROPERTY_EXTENSION_ID]
        self.assertEqual(
            body.pop('spec_version'), cluster['meta']['spec_version']
        )
        if list(body) == ['extension_type']:
            # The STIX version was the cluster's only MISP value
            del extensions[MISP_PROPERTY_EXTENSION_ID]
            if not extensions:
                del content['extensions']
        expected['labels'][:3] = [
            f'misp:galaxy-name="{galaxy["name"]}"',
            f'misp:galaxy-type="{galaxy["type"]}"',
            f'misp:galaxy-uuid="{galaxy["uuid"]}"',
            cluster['tag_name']
        ]
        self.assertEqual(content, expected)

    def _test_event_with_threat_actor_galaxy(self, event):
        galaxy = event['Galaxy'][0]
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        threat_actor = self._run_galaxy_tests(event, timestamp)
        self.assertEqual(threat_actor.type, 'threat-actor')
        self._check_galaxy_features(threat_actor, galaxy, timestamp)

    def _test_event_with_tool_galaxy(self, event):
        galaxy = event['Galaxy'][0]
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        tool = self._run_galaxy_tests(event, timestamp)
        self.assertEqual(tool.type, 'tool')
        self._check_galaxy_features(tool, galaxy, timestamp)

    def _test_event_with_vulnerability_galaxy(self, event):
        galaxy = event['Galaxy'][0]
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        vulnerability = self._run_galaxy_tests(event, timestamp)
        self.assertEqual(vulnerability.type, 'vulnerability')
        self._check_galaxy_features(vulnerability, galaxy, timestamp)

    def _test_event_with_colliding_galaxy_meta_keys(self, event):
        cluster = event['Galaxy'][0]['GalaxyCluster'][0]
        self.parser.parse_misp_event(event)
        threat_actor = self.parser.stix_objects[-1]
        self.assertEqual(threat_actor.type, 'threat-actor')
        # `TTP` and `ttp` share one name, the last value wins - the same rule
        # as on observables - and the fold is reported. The channel can carry
        # one spelling per name: it follows the value the name keeps, written
        # as MISP spelled it, so `TTP` is not listed.
        extension = self._misp_extension(threat_actor)
        self.assertEqual(extension['ttp'], cluster['meta']['ttp'][0])
        self.assertNotIn('TTP', extension)
        self._check_extension_property_names(threat_actor)
        self._check_original_names(
            threat_actor, {'cfr_type_of_incident': 'cfr-type-of-incident'}
        )
        collision_warning, = self.parser.warnings[event['uuid']]
        for text in (f'"{cluster["value"]}"', 'meta key "ttp"',
                     'written as "ttp" in the MISP property extension',
                     'only its spelling is carried'):
            self.assertIn(text, collision_warning)

    def _test_event_with_galaxy_meta_key_folding_to_the_channel(self, event):
        cluster = event['Galaxy'][0]['GalaxyCluster'][0]
        self.parser.parse_misp_event(event)
        threat_actor = self.parser.stix_objects[-1]
        self.assertEqual(threat_actor.type, 'threat-actor')
        # The escape keeps the key off the channel's own name: the key keeps
        # its value, and the channel spells it back next to the record it
        # would have destroyed.
        self.assertEqual(
            self._misp_extension(threat_actor)['misp_original_names'],
            cluster['meta']['Original Names'][0]
        )
        self._check_extension_property_names(threat_actor)
        self._check_original_names(
            threat_actor,
            {
                'cfr_type_of_incident': 'cfr-type-of-incident',
                'misp_original_names': 'Original Names'
            }
        )
        self.assertEqual(dict(self.parser.errors), {})
        self.assertEqual(dict(self.parser.warnings), {})

    def _test_event_with_galaxy_meta_keys_outside_the_charset(self, event):
        galaxy = event['Galaxy'][0]
        meta = galaxy['GalaxyCluster'][0]['meta']
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        threat_actor = self._run_galaxy_tests(event, timestamp)
        self.assertEqual(threat_actor.type, 'threat-actor')
        self._check_galaxy_features(threat_actor, galaxy, timestamp)
        # Every leftover key lands under its folded name, with the value MISP
        # had, one value as a scalar; the channel lists the ones the fold
        # changed, by folded name, and not the control the fold left alone.
        extension = self._misp_extension(threat_actor)
        self.assertEqual(extension['capital'], meta['Capital'])
        self.assertEqual(
            extension['origin_storm_0558'], meta['origin:Storm-0558'][0]
        )
        self.assertEqual(
            extension['procedure_examples'], meta['Procedure Examples'][0]
        )
        self.assertEqual(
            extension['target_category'], meta['target_category'][0]
        )
        self._check_extension_property_names(threat_actor)
        self._check_original_names(
            threat_actor,
            {
                'capital': 'Capital',
                'cfr_type_of_incident': 'cfr-type-of-incident',
                'origin_storm_0558': 'origin:Storm-0558',
                'procedure_examples': 'Procedure Examples'
            }
        )
        self.assertEqual(self.parser.warnings, {})

    def _test_event_with_galaxies_with_first_and_last_seen(self, event):
        self.parser.parse_misp_event(event)
        *stix_objects, intrusion_set = self._strip_misp_extensions()[2:]
        self.assertEqual(
            [stix_object.type for stix_object in stix_objects],
            ['attack-pattern', 'tool', 'vulnerability', 'location']
        )
        # A type with no such property carries them in its MISP property
        # extension, as MISP had them
        *galaxies, _ = event['Galaxy']
        for stix_object, galaxy in zip(stix_objects, galaxies):
            meta = galaxy['GalaxyCluster'][0]['meta']
            extension = self._misp_extension(stix_object)
            for field in ('first_seen', 'last_seen'):
                self.assertEqual(extension[field], meta[field][0])
                self.assertNotIn(field, stix_object)
            self._check_extension_property_names(stix_object)
        # A type with both keeps them as its own properties
        self.assertEqual(intrusion_set.type, 'intrusion-set')
        meta = event['Galaxy'][-1]['GalaxyCluster'][0]['meta']
        for field in ('first_seen', 'last_seen'):
            self.assertEqual(
                intrusion_set[field], self._datetime_from_str(meta[field][0])
            )
        self.assertNotIn('extensions', intrusion_set)
        self.assertEqual(dict(self.parser.warnings), {})
        self.assertEqual(dict(self.parser.errors), {})

    def _test_event_with_galaxy_meta_key_with_no_value(self, event):
        self.parser.parse_misp_event(event)
        threat_actor = self.parser.stix_objects[-1]
        self.assertEqual(threat_actor.type, 'threat-actor')
        # Nothing to carry: neither the name nor its spelling is written
        self.assertNotIn('no_value', self._misp_extension(threat_actor))
        self._check_original_names(
            threat_actor, {'cfr_type_of_incident': 'cfr-type-of-incident'}
        )
        self.assertEqual(self.parser.warnings, {})

    def _test_event_with_galaxy_meta_key_the_extension_escapes(self, event):
        meta = event['Galaxy'][0]['GalaxyCluster'][0]['meta']
        self.parser.parse_misp_event(event)
        threat_actor = self.parser.stix_objects[-1]
        self.assertEqual(threat_actor.type, 'threat-actor')
        # The fold ends with a suffix the base schema of an extension body
        # types as hex: the trailing `_` escapes it, and the channel spells
        # the key back
        extension = self._misp_extension(threat_actor)
        self.assertEqual(
            extension['origin_temp_hex_'], meta['origin:Temp.Hex'][0]
        )
        self.assertNotIn('origin_temp_hex', extension)
        self._check_extension_property_names(threat_actor)
        self._check_original_names(
            threat_actor,
            {
                'cfr_type_of_incident': 'cfr-type-of-incident',
                'origin_temp_hex_': 'origin:Temp.Hex'
            }
        )
        self.assertEqual(self.parser.warnings, {})


class TestSTIX21JSONGalaxiesExport(TestSTIX21GalaxiesExport):
    _mapping_types = MISPtoSTIX21Mapping

    @classmethod
    def tearDownClass(self):
        galaxies_documentation = GalaxiesDocumentationUpdater(
            'misp_galaxies_to_stix21',
            self._galaxies_v21,
            'export'
        )
        galaxies_documentation.check_export_mapping()

    def test_event_with_attack_pattern_galaxy(self):
        event = get_event_with_attack_pattern_galaxy()
        self._test_event_with_attack_pattern_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1],
            summary=', '.join(sorted(self._mapping_types.attack_pattern_types()))
        )

    def test_event_with_colliding_galaxy_meta_keys(self):
        event = get_event_with_colliding_galaxy_meta_keys()
        self._test_event_with_colliding_galaxy_meta_keys(event['Event'])

    def test_event_with_galaxy_meta_keys_outside_the_charset(self):
        event = get_event_with_galaxy_meta_keys_outside_the_charset()
        self._test_event_with_galaxy_meta_keys_outside_the_charset(
            event['Event']
        )

    def test_event_with_galaxy_meta_key_folding_to_the_channel(self):
        event = get_event_with_galaxy_meta_key_folding_to_the_channel()
        self._test_event_with_galaxy_meta_key_folding_to_the_channel(
            event['Event']
        )

    def test_event_with_galaxy_meta_key_the_extension_escapes(self):
        event = get_event_with_galaxy_meta_key_the_extension_escapes()
        self._test_event_with_galaxy_meta_key_the_extension_escapes(
            event['Event']
        )

    def test_event_with_galaxies_with_first_and_last_seen(self):
        event = get_event_with_galaxies_with_first_and_last_seen()
        self._test_event_with_galaxies_with_first_and_last_seen(event['Event'])

    def test_event_with_galaxy_meta_key_with_no_value(self):
        event = get_event_with_galaxy_meta_key_with_no_value()
        self._test_event_with_galaxy_meta_key_with_no_value(event['Event'])

    def test_event_with_custom_galaxy_meta_keys_outside_the_dictionary_charset(self):
        event = get_event_with_custom_galaxy_meta_keys_outside_the_dictionary_charset()
        self._test_event_with_custom_galaxy(event['Event'])

    def test_event_with_cluster_tag_names_by_uuid(self):
        event = get_event_with_cluster_tag_names_by_uuid()
        self._test_event_with_cluster_tag_names_by_uuid(event['Event'])

    def test_event_with_a_cluster_tag_name_by_uuid_on_the_event_only(self):
        event = get_event_with_cluster_tag_names_by_uuid(on_records=False)
        self._test_event_with_a_cluster_tag_name_by_uuid_on_one_side(
            event['Event']
        )

    def test_event_with_a_cluster_tag_name_by_uuid_on_records_only(self):
        event = get_event_with_cluster_tag_names_by_uuid(on_event=False)
        self._test_event_with_a_cluster_tag_name_by_uuid_on_one_side(
            event['Event']
        )

    def test_event_with_unmapped_cluster_tag_names_by_uuid(self):
        event = get_event_with_unmapped_cluster_tag_names_by_uuid()
        self._test_event_with_unmapped_cluster_tag_names_by_uuid(
            event['Event']
        )

    def test_events_sharing_a_cluster_tag_name_by_uuid(self):
        shared, other = get_events_sharing_a_cluster_tag_name_by_uuid()
        self._test_events_sharing_a_cluster_tag_name_by_uuid(
            shared['Event'], other['Event']
        )

    def test_event_with_cluster_tags_on_a_pair_attribute(self):
        event = get_event_with_cluster_tags_on_a_pair_attribute()
        self._test_event_with_cluster_tags_on_a_pair_attribute(event['Event'])

    def test_event_with_cluster_tags_of_an_unmapped_galaxy(self):
        event = get_event_with_cluster_tags_of_an_unmapped_galaxy()
        self._test_event_with_cluster_tags_of_an_unmapped_galaxy(
            event['Event']
        )

    def test_event_with_course_of_action_galaxy(self):
        event = get_event_with_course_of_action_galaxy()
        self._test_event_with_course_of_action_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1],
            summary=', '.join(sorted(self._mapping_types.course_of_action_types()))
        )

    def test_event_with_custom_attack_pattern_20_galaxy(self):
        event = get_event_with_custom_attack_pattern_galaxy('2.0')
        self._test_event_with_attack_pattern_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_attack_pattern_21_galaxy(self):
        event = get_event_with_custom_attack_pattern_galaxy('2.1')
        self._test_event_with_attack_pattern_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_campaign_20_galaxy(self):
        event = get_event_with_custom_campaign_galaxy('2.0')
        self._test_event_with_campaign_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_campaign_21_galaxy(self):
        event = get_event_with_custom_campaign_galaxy('2.1')
        self._test_event_with_campaign_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_course_of_action_20_galaxy(self):
        event = get_event_with_custom_course_of_action_galaxy('2.0')
        self._test_event_with_course_of_action_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_course_of_action_21_galaxy(self):
        event = get_event_with_custom_course_of_action_galaxy('2.1')
        self._test_event_with_course_of_action_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_galaxy(self):
        event = get_event_with_custom_galaxy()
        self._test_event_with_custom_galaxy(event['Event'])

    def test_event_with_custom_intrusion_set_20_galaxy(self):
        event = get_event_with_custom_intrusion_set_galaxy('2.0')
        self._test_event_with_intrusion_set_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_intrusion_set_21_galaxy(self):
        event = get_event_with_custom_intrusion_set_galaxy('2.1')
        self._test_event_with_intrusion_set_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_location_galaxy(self):
        event = get_event_with_custom_location_galaxy()
        self._test_event_with_location_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_malware_20_galaxy(self):
        event = get_event_with_custom_malware_galaxy('2.0')
        self._test_event_with_malware_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_malware_21_galaxy(self):
        event = get_event_with_custom_malware_galaxy('2.1')
        self._test_event_with_malware_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_threat_actor_20_galaxy(self):
        event = get_event_with_custom_threat_actor_galaxy('2.0')
        self._test_event_with_threat_actor_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_threat_actor_21_galaxy(self):
        event = get_event_with_custom_threat_actor_galaxy('2.1')
        self._test_event_with_threat_actor_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_tool_20_galaxy(self):
        event = get_event_with_custom_tool_galaxy('2.0')
        self._test_event_with_tool_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_tool_21_galaxy(self):
        event = get_event_with_custom_tool_galaxy('2.1')
        self._test_event_with_tool_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_vulnerability_20_galaxy(self):
        event = get_event_with_custom_vulnerability_galaxy('2.0')
        self._test_event_with_vulnerability_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_custom_vulnerability_21_galaxy(self):
        event = get_event_with_custom_vulnerability_galaxy('2.1')
        self._test_event_with_vulnerability_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_intrusion_set_galaxy(self):
        event = get_event_with_intrusion_set_galaxy()
        self._test_event_with_intrusion_set_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1],
            summary=', '.join(sorted(self._mapping_types.intrusion_set_types()))
        )

    def test_event_with_location_galaxies(self):
        event = get_event_with_location_galaxies()
        self._test_event_with_location_galaxies(event['Event'])
        for galaxy, location in zip(self.parser._misp_event.galaxies, self.parser.stix_objects[-2:]):
            self._populate_documentation(galaxy=galaxy, stix=location)

    def test_event_with_malformed_region_galaxy(self):
        # A custom region cluster whose value has no ' - ' separator (e.g.
        # "Antarctica") must not raise an IndexError and abort the export.
        event = get_event_with_malformed_region_galaxy()
        galaxy = event['Event']['Galaxy'][0]
        cluster = galaxy['GalaxyCluster'][0]
        timestamp = self._datetime_from_timestamp(event['Event']['timestamp'])
        location = self._run_galaxy_tests(event['Event'], timestamp)
        self.assertEqual(location.type, 'location')
        self.assertEqual(location.name, cluster['value'])
        self.assertEqual(location.region, cluster['value'].lower())

    def test_event_with_malware_galaxy(self):
        event = get_event_with_malware_galaxy()
        self._test_event_with_malware_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1],
            summary=', '.join(sorted(self._mapping_types.malware_types()))
        )

    def test_event_with_region_galaxy_without_description(self):
        event = get_event_with_region_galaxy_without_description()
        self._test_event_with_region_galaxy_without_description(event['Event'])

    def test_event_with_sector_galaxy(self):
        event = get_event_with_sector_galaxy()
        self._test_event_with_sector_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_attributes_collection_with_sector_galaxy(self):
        self._test_attributes_collection_with_sector_galaxy(
            get_attributes_collection_with_sector_galaxy()
        )

    def test_attributes_collection_with_custom_galaxy(self):
        # With no timestamp to give the cluster, the `misp-galaxy-cluster`,
        # whose type requires both, is created and modified at export time
        attributes = get_attributes_collection_with_custom_galaxy()
        cluster = attributes['Galaxy'][0]['GalaxyCluster'][0]
        self.assertNotIn('timestamp', cluster)
        before = datetime.now(timezone.utc).replace(microsecond=0)
        self.parser.parse_misp_attributes(attributes)
        after = datetime.now(timezone.utc)
        custom_galaxy, = (
            stix_object for stix_object in self.parser.stix_objects
            if stix_object.type == 'misp-galaxy-cluster'
        )
        self.assertEqual(
            custom_galaxy.id, f"misp-galaxy-cluster--{cluster['uuid']}"
        )
        self.assertEqual(custom_galaxy.created, custom_galaxy.modified)
        self.assertLessEqual(before, custom_galaxy.created)
        self.assertLessEqual(custom_galaxy.created, after)

    def test_attributes_collection_with_meta_less_galaxies(self):
        self._test_attributes_collection_with_meta_less_galaxies(
            get_attributes_collection_with_meta_less_galaxies()
        )

    def test_attributes_collection_with_meta_less_acs_marking(self):
        self._test_attributes_collection_with_meta_less_acs_marking(
            get_attributes_collection_with_meta_less_acs_marking()
        )

    def test_roundtrip_with_meta_less_acs_marking(self):
        # A meta-less ACS marking Galaxy Cluster exports to a marking-definition
        # whose ACS property-extension is empty. Re-importing that output used
        # to abort the whole bundle (KeyError on the absent extension fields);
        # it must now round-trip cleanly: no error, and the rest of the event
        # is reconstructed faithfully.
        attributes = get_attributes_collection_with_meta_less_acs_marking()
        misp_attribute = attributes['Attribute'][0]
        self.parser.parse_misp_attributes(attributes)
        import_parser = InternalSTIX2toMISPParser()
        import_parser.load_stix_bundle(self.parser.bundle)
        import_parser.parse_stix_bundle()
        self.assertEqual(import_parser.errors, {})
        event = import_parser.misp_event
        self.assertEqual(len(event.attributes), 1)
        self.assertEqual(event.attributes[0].value, misp_attribute['value'])

    def test_event_with_stix_acs_marking_galaxy(self):
        self._test_event_with_stix_acs_marking_galaxy(
            get_event_with_acs_marking_galaxy(),
            get_event_with_stix_acs_marking_galaxy()
        )

    def test_event_with_stix_attack_pattern_galaxy(self):
        self._test_event_with_stix_galaxy(
            get_event_with_custom_attack_pattern_galaxy('2.0'),
            get_event_with_stix_attack_pattern_galaxy('2.0')
        )
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_stix_campaign_galaxy(self):
        self._test_event_with_stix_galaxy(
            get_event_with_custom_campaign_galaxy('2.0'),
            get_event_with_stix_campaign_galaxy('2.0')
        )
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_stix_course_of_action_galaxy(self):
        self._test_event_with_stix_galaxy(
            get_event_with_custom_course_of_action_galaxy('2.0'),
            get_event_with_stix_course_of_action_galaxy('2.0')
        )
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_stix_intrusion_set_galaxy(self):
        self._test_event_with_stix_galaxy(
            get_event_with_custom_intrusion_set_galaxy('2.0'),
            get_event_with_stix_intrusion_set_galaxy('2.0')
        )
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_stix_location_galaxy(self):
        self._test_event_with_stix_galaxy(
            get_event_with_custom_location_galaxy(),
            get_event_with_stix_location_galaxy()
        )
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_stix_malware_galaxy(self):
        self._test_event_with_stix_galaxy(
            get_event_with_custom_malware_galaxy('2.0'),
            get_event_with_stix_malware_galaxy('2.0')
        )
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_stix_threat_actor_galaxy(self):
        self._test_event_with_stix_galaxy(
            get_event_with_custom_threat_actor_galaxy('2.0'),
            get_event_with_stix_threat_actor_galaxy('2.0')
        )
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_stix_tool_galaxy(self):
        self._test_event_with_stix_galaxy(
            get_event_with_custom_tool_galaxy('2.0'),
            get_event_with_stix_tool_galaxy('2.0')
        )
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_stix_vulnerability_galaxy(self):
        self._test_event_with_stix_galaxy(
            get_event_with_custom_vulnerability_galaxy('2.0'),
            get_event_with_stix_vulnerability_galaxy('2.0')
        )
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1]
        )

    def test_event_with_threat_actor_galaxy(self):
        event = get_event_with_threat_actor_galaxy()
        self._test_event_with_threat_actor_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1],
            summary=', '.join(sorted(self._mapping_types.threat_actor_types()))
        )

    def test_event_with_tool_galaxy(self):
        event = get_event_with_tool_galaxy()
        self._test_event_with_tool_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1],
            summary=', '.join(sorted(self._mapping_types.tool_types()))
        )

    def test_event_with_vulnerability_galaxy(self):
        event = get_event_with_vulnerability_galaxy()
        self._test_event_with_vulnerability_galaxy(event['Event'])
        self._populate_documentation(
            galaxy=self.parser._misp_event.galaxies[0],
            stix=self.parser.stix_objects[-1],
            summary=', '.join(sorted(self._mapping_types.vulnerability_types()))
        )

    def test_attribute_with_attack_pattern_galaxy(self):
        attribute = get_indicator_attribute_with_galaxy()
        misp_attribute = {"Attribute": [attribute]}
        self.parser.parse_misp_attributes(misp_attribute)
        self.assertIsNotNone(self.parser.bundle)


class TestSTIX21MISPGalaxiesExport(TestSTIX21GalaxiesExport):
    def test_event_with_attack_pattern_galaxy(self):
        event = get_event_with_attack_pattern_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_attack_pattern_galaxy(misp_event)

    def test_event_with_colliding_galaxy_meta_keys(self):
        event = get_event_with_colliding_galaxy_meta_keys()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_colliding_galaxy_meta_keys(misp_event)

    def test_event_with_galaxy_meta_keys_outside_the_charset(self):
        event = get_event_with_galaxy_meta_keys_outside_the_charset()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_galaxy_meta_keys_outside_the_charset(misp_event)

    def test_event_with_galaxy_meta_key_folding_to_the_channel(self):
        event = get_event_with_galaxy_meta_key_folding_to_the_channel()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_galaxy_meta_key_folding_to_the_channel(misp_event)

    def test_event_with_galaxy_meta_key_the_extension_escapes(self):
        event = get_event_with_galaxy_meta_key_the_extension_escapes()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_galaxy_meta_key_the_extension_escapes(misp_event)

    def test_event_with_galaxies_with_first_and_last_seen(self):
        event = get_event_with_galaxies_with_first_and_last_seen()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_galaxies_with_first_and_last_seen(misp_event)

    def test_event_with_galaxy_meta_key_with_no_value(self):
        event = get_event_with_galaxy_meta_key_with_no_value()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_galaxy_meta_key_with_no_value(misp_event)

    def test_event_with_custom_galaxy_meta_keys_outside_the_dictionary_charset(self):
        event = get_event_with_custom_galaxy_meta_keys_outside_the_dictionary_charset()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_custom_galaxy(misp_event)

    def test_event_with_cluster_tag_names_by_uuid(self):
        event = get_event_with_cluster_tag_names_by_uuid()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_cluster_tag_names_by_uuid(misp_event)

    def test_event_with_a_cluster_tag_name_by_uuid_on_the_event_only(self):
        event = get_event_with_cluster_tag_names_by_uuid(on_records=False)
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_a_cluster_tag_name_by_uuid_on_one_side(
            misp_event
        )

    def test_event_with_a_cluster_tag_name_by_uuid_on_records_only(self):
        event = get_event_with_cluster_tag_names_by_uuid(on_event=False)
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_a_cluster_tag_name_by_uuid_on_one_side(
            misp_event
        )

    def test_event_with_unmapped_cluster_tag_names_by_uuid(self):
        event = get_event_with_unmapped_cluster_tag_names_by_uuid()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_unmapped_cluster_tag_names_by_uuid(misp_event)

    def test_events_sharing_a_cluster_tag_name_by_uuid(self):
        misp_events = []
        for event in get_events_sharing_a_cluster_tag_name_by_uuid():
            misp_event = MISPEvent()
            misp_event.from_dict(**event)
            misp_events.append(misp_event)
        self._test_events_sharing_a_cluster_tag_name_by_uuid(*misp_events)

    def test_event_with_cluster_tags_on_a_pair_attribute(self):
        event = get_event_with_cluster_tags_on_a_pair_attribute()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_cluster_tags_on_a_pair_attribute(misp_event)

    def test_event_with_cluster_tags_of_an_unmapped_galaxy(self):
        event = get_event_with_cluster_tags_of_an_unmapped_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_cluster_tags_of_an_unmapped_galaxy(misp_event)

    def test_event_with_course_of_action_galaxy(self):
        event = get_event_with_course_of_action_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_course_of_action_galaxy(misp_event)

    def test_event_with_custom_attack_pattern_20_galaxy(self):
        event = get_event_with_custom_attack_pattern_galaxy('2.0')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_attack_pattern_galaxy(misp_event)

    def test_event_with_custom_attack_pattern_21_galaxy(self):
        event = get_event_with_custom_attack_pattern_galaxy('2.1')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_attack_pattern_galaxy(misp_event)

    def test_event_with_custom_campaign_20_galaxy(self):
        event = get_event_with_custom_campaign_galaxy('2.0')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_campaign_galaxy(misp_event)

    def test_event_with_custom_campaign_21_galaxy(self):
        event = get_event_with_custom_campaign_galaxy('2.1')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_campaign_galaxy(misp_event)

    def test_event_with_custom_course_of_action_20_galaxy(self):
        event = get_event_with_custom_course_of_action_galaxy('2.0')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_course_of_action_galaxy(misp_event)

    def test_event_with_custom_course_of_action_21_galaxy(self):
        event = get_event_with_custom_course_of_action_galaxy('2.1')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_course_of_action_galaxy(misp_event)

    def test_event_with_custom_galaxy(self):
        event = get_event_with_custom_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_custom_galaxy(misp_event)

    def test_event_with_custom_intrusion_set_20_galaxy(self):
        event = get_event_with_custom_intrusion_set_galaxy('2.0')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_intrusion_set_galaxy(misp_event)

    def test_event_with_custom_intrusion_set_21_galaxy(self):
        event = get_event_with_custom_intrusion_set_galaxy('2.1')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_intrusion_set_galaxy(misp_event)

    def test_event_with_custom_location_galaxy(self):
        event = get_event_with_custom_location_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_location_galaxy(misp_event)

    def test_event_with_custom_malware_20_galaxy(self):
        event = get_event_with_custom_malware_galaxy('2.0')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_malware_galaxy(misp_event)

    def test_event_with_custom_malware_21_galaxy(self):
        event = get_event_with_custom_malware_galaxy('2.1')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_malware_galaxy(misp_event)

    def test_event_with_custom_threat_actor_20_galaxy(self):
        event = get_event_with_custom_threat_actor_galaxy('2.0')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_threat_actor_galaxy(misp_event)

    def test_event_with_custom_threat_actor_21_galaxy(self):
        event = get_event_with_custom_threat_actor_galaxy('2.1')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_threat_actor_galaxy(misp_event)

    def test_event_with_custom_tool_20_galaxy(self):
        event = get_event_with_custom_tool_galaxy('2.0')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_tool_galaxy(misp_event)

    def test_event_with_custom_tool_21_galaxy(self):
        event = get_event_with_custom_tool_galaxy('2.1')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_tool_galaxy(misp_event)

    def test_event_with_custom_vulnerability_20_galaxy(self):
        event = get_event_with_custom_vulnerability_galaxy('2.0')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_vulnerability_galaxy(misp_event)

    def test_event_with_custom_vulnerability_21_galaxy(self):
        event = get_event_with_custom_vulnerability_galaxy('2.1')
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_vulnerability_galaxy(misp_event)

    def test_event_with_intrusion_set_galaxy(self):
        event = get_event_with_intrusion_set_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_intrusion_set_galaxy(misp_event)

    def test_event_with_location_galaxies(self):
        event = get_event_with_location_galaxies()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_location_galaxies(misp_event)

    def test_event_with_malware_galaxy(self):
        event = get_event_with_malware_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_malware_galaxy(misp_event)

    def test_event_with_region_galaxy_without_description(self):
        event = get_event_with_region_galaxy_without_description()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_region_galaxy_without_description(misp_event)

    def test_event_with_sector_galaxy(self):
        event = get_event_with_sector_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_sector_galaxy(misp_event)

    def test_event_with_threat_actor_galaxy(self):
        event = get_event_with_threat_actor_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_threat_actor_galaxy(misp_event)

    def test_event_with_tool_galaxy(self):
        event = get_event_with_tool_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_tool_galaxy(misp_event)

    def test_event_with_vulnerability_galaxy(self):
        event = get_event_with_vulnerability_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._test_event_with_vulnerability_galaxy(misp_event)

    def test_attribute_with_attack_pattern_galaxy(self):
        attribute = get_indicator_attribute_with_galaxy()
        misp_attribute = MISPAttribute()
        misp_attribute.from_dict(**attribute)
        self.parser.parse_misp_attributes([misp_attribute])
        self.assertIsNotNone(self.parser.bundle)

    def test_attribute_with_location_galaxy(self):
        self._test_attribute_with_location_galaxy(
            get_indicator_attribute_with_location_galaxy()
        )


class TestSTIX21ExportInteroperability(TestSTIX2Export, TestSTIX21):
    def setUp(self):
        self.parser = MISPtoSTIX21Parser(use_cti_uuids=True)

    def _run_galaxy_tests(self, event, expected_stix_id):
        orgc = event['Orgc']
        timestamp = event['timestamp']
        if not isinstance(timestamp, datetime):
            timestamp = self._datetime_from_timestamp(timestamp)
        self.parser.parse_misp_event(event)
        stix_objects = self.parser.stix_objects
        for stix_object in stix_objects:
            self.assertEqual(stix_object.spec_version, '2.1')
        identity, grouping = stix_objects
        identity_id = self._check_identity_features(identity, orgc, timestamp)
        object_ref = self._check_grouping_features(grouping, identity_id)[0]
        self.assertEqual(object_ref, expected_stix_id)


class TestSTIX21JSONExportInteroperability(TestSTIX21ExportInteroperability):
    def test_attack_pattern(self):
        event = get_event_with_attack_pattern_galaxy()['Event']
        self._run_galaxy_tests(
            event, 'attack-pattern--dcaa092b-7de9-4a21-977f-7fcb77e89c48'
        )

    def test_course_of_action(self):
        event = get_event_with_course_of_action_galaxy()['Event']
        self._run_galaxy_tests(
            event, 'course-of-action--2497ac92-e751-4391-82c6-1b86e34d0294'
        )

    def test_intrusion_set(self):
        event = get_event_with_intrusion_set_galaxy()['Event']
        self._run_galaxy_tests(
            event, 'intrusion-set--d6e88e18-81e8-4709-82d8-973095da1e70'
        )

    def test_malware(self):
        event = get_event_with_malware_galaxy()['Event']
        self._run_galaxy_tests(
            event, 'malware--b8eb28e4-48a6-40ae-951a-328714f75eda'
        )

    def test_tool(self):
        event = get_event_with_tool_galaxy()['Event']
        self._run_galaxy_tests(
            event, 'tool--bba595da-b73a-4354-aa6c-224d4de7cb4e'
        )


class TestSTIX21MISPExportInteroperability(TestSTIX21ExportInteroperability):
    def test_attack_pattern(self):
        event = get_event_with_attack_pattern_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._run_galaxy_tests(
            misp_event, 'attack-pattern--dcaa092b-7de9-4a21-977f-7fcb77e89c48'
        )

    def test_course_of_action(self):
        event = get_event_with_course_of_action_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._run_galaxy_tests(
            misp_event, 'course-of-action--2497ac92-e751-4391-82c6-1b86e34d0294'
        )

    def test_intrusion_set(self):
        event = get_event_with_intrusion_set_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._run_galaxy_tests(
            misp_event, 'intrusion-set--d6e88e18-81e8-4709-82d8-973095da1e70'
        )

    def test_malware(self):
        event = get_event_with_malware_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._run_galaxy_tests(
            misp_event, 'malware--b8eb28e4-48a6-40ae-951a-328714f75eda'
        )

    def test_tool(self):
        event = get_event_with_tool_galaxy()
        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._run_galaxy_tests(
            misp_event, 'tool--bba595da-b73a-4354-aa6c-224d4de7cb4e'
        )


class TestCollectionSTIX21Export(TestCollectionSTIX2Export):
    def test_exports_reduce_the_input_path_they_report(self):
        self._check_input_path_reduction(
            misp_to_stix2, misp_collection_to_stix2,
            *self._collection_files('test_events_collection'),
            version='2.1'
        )

    def test_collections_converting_nothing_keep_the_destination(self):
        self._check_collection_converting_nothing(
            misp_collection_to_stix2,
            *self._collection_files('test_events_collection'),
            version='2.1'
        )

    def test_a_crashing_export_reports_the_recorded_messages(self):
        # An export crash discards nothing the parser recorded before it: a
        # result carrying `fails` still reports the warnings and errors that
        # explain what the conversion had already dropped
        event = self._event_with_recorded_messages()
        self._check_single_export_reports_recorded_messages(
            misp_to_stix2, event, expected_error='Invalid TLSH value',
            version='2.1'
        )
        self._check_single_export_reports_recorded_messages(
            misp_collection_to_stix2, event,
            expected_error='Invalid TLSH value', version='2.1'
        )
        self._check_collection_export_reports_recorded_messages(
            misp_collection_to_stix2, event,
            expected_error='Invalid TLSH value', version='2.1'
        )

    def test_exports_refuse_to_overwrite_an_existing_output(self):
        input_files = self._collection_files('test_events_collection')
        # A single input file reports the refusal in the result dict its write
        # already sits in; a merged output raises it, like any other write it
        # cannot do on that path
        self._check_overwrite_policy(
            misp_to_stix2, input_files[0], recorded=True, version='2.1'
        )
        for kwargs in ({}, {'in_memory': True}):
            self._check_overwrite_policy(
                misp_collection_to_stix2, *input_files, single_output=True,
                version='2.1', **kwargs
            )
        self._check_destination_appearing_mid_conversion(
            misp_collection_to_stix2, *input_files, single_output=True,
            version='2.1'
        )

    def test_exports_write_owner_only_files(self):
        input_files = self._collection_files('test_events_collection')
        self._check_output_file_mode(
            misp_to_stix2, input_files[0], version='2.1'
        )
        for kwargs in ({}, {'in_memory': True}):
            self._check_output_file_mode(
                misp_collection_to_stix2, *input_files, single_output=True,
                version='2.1', **kwargs
            )
        # One output per input file: each one is owner-only as well
        self._check_output_file_mode(
            misp_collection_to_stix2, *input_files, version='2.1'
        )

    def test_interrupted_streamed_write_keeps_the_destination(self):
        # The streamed path is the one that used to write the output in
        # several steps, so an interrupted assembly left it truncated
        self._check_interrupted_write_keeps_the_destination(
            misp_collection_to_stix2,
            *self._collection_files('test_events_collection'),
            single_output=True, version='2.1'
        )

    def test_collection_default_output_location(self):
        input_files = [
            self._current_path / f'test_events_collection_{n}.json'
            for n in (1, 2)
        ]
        for kwargs in ({}, {'in_memory': True}):
            self._check_default_single_output(
                misp_collection_to_stix2, *input_files, version='2.1', **kwargs
            )
            self._check_created_output_directory(
                misp_collection_to_stix2, *input_files, version='2.1', **kwargs
            )

    def test_export_reports_dropped_content_without_debug(self):
        # export records an error for every attribute or object it could not
        # convert, but `_generate_traceback` only attached them when `debug`
        # was set - the default result claimed a plain success for a bundle
        # rendering only part of the event.
        results = self._export_event_with_invalid_hash('2.1')
        self.assertEqual(results['success'], 1)
        self.assertTrue(
            any(
                'Invalid TLSH value' in error
                for errors in results['errors'].values()
                for error in errors
            )
        )

    def test_attributes_collection(self):
        name = 'test_attributes_collection'
        output_file = self._current_path / f'{name}.json.out'
        reference_file = self._current_path / f'{name}_stix21.json'
        input_files = [self._current_path / f'{name}_{n}.json' for n in (1, 2)]
        self.assertEqual(
            misp_collection_to_stix2(
                *input_files, version='2.1', single_output=True,
                output_name=output_file
            ),
            {'success': 1, 'results': [output_file]}
        )
        self._check_stix2_results_export(output_file, reference_file)
        self.assertEqual(
            misp_collection_to_stix2(
                *input_files, version='2.1', in_memory=True,
                single_output=True, output_name=output_file, overwrite=True
            ),
            {'success': 1, 'results': [output_file]}
        )
        self._check_stix2_results_export(output_file, reference_file)
        self.assertEqual(
            misp_collection_to_stix2(*input_files, version='2.1'),
            {
                'success': 1,
                'results': [
                    self._current_path / f'{name}_{n}.json.out' for n in (1, 2)
                ]
            }
        )

    def test_objects_collection(self):
        name = 'test_objects_collection'
        output_file = self._current_path / f'{name}.json.out'
        reference_file = self._current_path / f'{name}_stix21.json'
        input_files = [self._current_path / f'{name}_{n}.json' for n in (1, 2)]
        self.assertEqual(
            misp_collection_to_stix2(
                *input_files, version='2.1', single_output=True,
                output_name=output_file
            ),
            {'success': 1, 'results': [output_file]}
        )
        self._check_stix2_results_export(output_file, reference_file)
        self.assertEqual(
            misp_collection_to_stix2(
                *input_files, version='2.1', in_memory=True,
                single_output=True, output_name=output_file, overwrite=True
            ),
            {'success': 1, 'results': [output_file]}
        )
        self._check_stix2_results_export(output_file, reference_file)

    def test_events_collection(self):
        name = 'test_events_collection'
        output_file = self._current_path / f'{name}.json.out'
        reference_file = self._current_path / f'{name}_stix21.json'
        input_files = [self._current_path / f'{name}_{n}.json' for n in (1, 2)]
        self.assertEqual(
            misp_collection_to_stix2(
                *input_files, version='2.1', single_output=True,
                output_name=output_file
            ),
            {'success': 1, 'results': [output_file]}
        )
        self._check_stix2_results_export(output_file, reference_file)
        self.assertEqual(
            misp_collection_to_stix2(
                *input_files, version='2.1', in_memory=True,
                single_output=True, output_name=output_file, overwrite=True
            ),
            {'success': 1, 'results': [output_file]}
        )
        self._check_stix2_results_export(output_file, reference_file)
        self.assertEqual(
            misp_collection_to_stix2(*input_files, version='2.1'),
            {
                'success': 1,
                'results': [
                    self._current_path / f'{name}_{n}.json.out' for n in (1, 2)
                ]
            }
        )
        for n in (1, 2):
            self._check_stix2_results_export(
                self._current_path / f'{name}_{n}.json.out',
                self._current_path / f'test_event{n}_stix21.json'
            )


    def test_event_export(self):
        name = 'test_events_collection_1.json'
        filename = self._current_path / name
        output_file = self._current_path / f'{name}.out'
        reference_file = self._current_path / 'test_event1_stix21.json'
        self.assertEqual(
            misp_to_stix2(filename, version='2.1'),
            {'success': 1, 'results': [output_file]}
        )
        self._check_stix2_results_export(output_file, reference_file)
        self.assertEqual(
            misp_collection_to_stix2(
                filename, version='2.1', overwrite=True
            ),
            {'success': 1, 'results': [output_file]}
        )
        self._check_stix2_results_export(output_file, reference_file)


class TestFeedSTIX21Export(TestSTIX2Export):
    def setUp(self):
        self.parser = MISPtoSTIX21Parser()

    def _check_attributes_feed(self, indicators, od_objects, relationships,
                               nt_observables, ip_observables, attributes):
        for index, attribute in enumerate(attributes):
            if 'Attribute' in attribute:
                attribute = attribute['Attribute']
            attribute_uuid = attribute['uuid']
            indicator = indicators[index]
            observed_data = od_objects[index]
            relationship = relationships[index]
            network_traffic = nt_observables[index]
            ip_address = ip_observables[index]
            self._assert_multiple_equal(
                indicator.id, relationship.source_ref,
                f'indicator--{attribute_uuid}'
            )
            self._assert_multiple_equal(
                observed_data.id, relationship.target_ref,
                f'observed-data--{attribute_uuid}'
            )
            self.assertEqual(network_traffic.id, f'network-traffic--{attribute_uuid}')
            self.assertEqual(ip_address.id, f'ipv4-addr--{attribute_uuid}')

    def _test_attributes_feed(self, attributes):
        (identity1, od1, nt1, ip1, indicator1, relationship1,
         od2, nt2, ip2, indicator2, relationship2,
         od3, nt3, ip3, indicator3, relationship3,
         od4, nt4, ip4, indicator4, relationship4) = self.parser.bundle.objects
        self.assertEqual(identity1.id, 'identity--a0c22599-9e58-4da4-96ac-7051603fa951')
        self.assertEqual(identity1.name, 'MISP-Project')
        indicators = (indicator1, indicator2, indicator3, indicator4)
        observed_data_objects = (od1, od2, od3, od4)
        relationships = (relationship1, relationship2, relationship3, relationship4)
        network_traffic_observables = (nt1, nt2, nt3, nt4)
        ip_address_observables = (ip1, ip2, ip3, ip4)
        self._check_attributes_feed(
            indicators, observed_data_objects, relationships,
            network_traffic_observables, ip_address_observables, attributes
        )

    def _test_split_attributes_feed(self, bundle1, bundle2, attributes):
        (identity1, od1, nt1, ip1, indicator1, relationship1,
         od2, nt2, ip2, indicator2, relationship2) = bundle1.objects
        (identity2, od3, nt3, ip3, indicator3, relationship3,
         od4, nt4, ip4, indicator4, relationship4) = bundle2.objects
        self._assert_multiple_equal(
            'identity--a0c22599-9e58-4da4-96ac-7051603fa951',
            identity1.id, identity2.id
        )
        self._assert_multiple_equal(
            'MISP-Project', identity1.name, identity2.name
        )
        indicators = (indicator1, indicator2, indicator3, indicator4)
        observed_data_objects = (od1, od2, od3, od4)
        relationships = (relationship1, relationship2, relationship3, relationship4)
        network_traffic_observables = (nt1, nt2, nt3, nt4)
        ip_address_observables = (ip1, ip2, ip3, ip4)
        self._check_attributes_feed(
            indicators, observed_data_objects, relationships,
            network_traffic_observables, ip_address_observables, attributes
        )


class TestFeedSTIX21JSONExport(TestFeedSTIX21Export):
    def test_attributes_feed(self):
        attributes = get_attributes_feed()
        for attribute in attributes:
            self.parser.parse_misp_attribute(attribute)
        self._test_attributes_feed(attributes)

    def test_split_attributes_feed(self):
        attributes = get_attributes_feed()
        for attribute in attributes[:2]:
            self.parser.parse_misp_attribute(attribute)
        bundle1 = self.parser.bundle
        for attribute in attributes[2:]:
            self.parser.parse_misp_attribute(attribute)
        bundle2 = self.parser.bundle
        self._test_split_attributes_feed(bundle1, bundle2, attributes)


class TestFeedSTIX21MISPExport(TestFeedSTIX21Export):
    def test_attributes_feed(self):
        attributes = get_attributes_feed()
        for attribute in attributes:
            attribute['Attribute']['Event'] = attribute['Event']
            misp_attribute = MISPAttribute()
            misp_attribute.from_dict(**attribute)
            self.parser.parse_misp_attribute(misp_attribute)
        self._test_attributes_feed(attributes)

    def test_split_attributes_feed(self):
        attributes = get_attributes_feed()
        for attribute in attributes[:2]:
            attribute['Attribute']['Event'] = attribute['Event']
            misp_attribute = MISPAttribute()
            misp_attribute.from_dict(**attribute)
            self.parser.parse_misp_attribute(misp_attribute)
        bundle1 = self.parser.bundle
        for attribute in attributes[2:]:
            attribute['Attribute']['Event'] = attribute['Event']
            misp_attribute = MISPAttribute()
            misp_attribute.from_dict(**attribute)
            self.parser.parse_misp_attribute(misp_attribute)
        bundle2 = self.parser.bundle
        self._test_split_attributes_feed(bundle1, bundle2, attributes)
