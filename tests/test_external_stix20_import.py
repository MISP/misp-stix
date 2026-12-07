#!/usr/bin/env python
# -*- coding: utf-8 -*-

from .test_external_stix20_bundles import (
    TestExternalSTIX20Bundles, TLP_1_0_EXPECTED_TAGS)
from ._test_stix import TestSTIX20
from ._test_stix_import import (
    SANITISED_PRODUCER, SANITISED_TAG_VALUE, SMUGGLING_PRODUCER,
    SMUGGLING_TAG_VALUE, TestExternalSTIX2Import, TestSTIX20Import,
    UUIDv4, MISP_org_uuid)
from datetime import datetime, timezone
from uuid import uuid5


class TestExternalSTIX20Import(TestExternalSTIX2Import, TestSTIX20, TestSTIX20Import):

    ############################################################################
    #                         MISP EVENT IMPORT TESTS.                         #
    ############################################################################

    def test_stix20_classification_forced_internal_warns_on_mismatch(self):
        from misp_stix_converter import stix_2_to_misp
        from pathlib import Path
        from tempfile import TemporaryDirectory
        bundle = TestExternalSTIX20Bundles.get_bundle_with_campaign_galaxy()
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'external.stix20.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                f.write(bundle.serialize())
            results = stix_2_to_misp(filename, output_dir=Path(tmp_dir))
            self.assertEqual(results['success'], 1)
            self.assertNotIn('warnings', results)
            results = stix_2_to_misp(
                filename, classification='external', output_dir=Path(tmp_dir),
                overwrite=True
            )
            self.assertEqual(results['success'], 1)
            self.assertNotIn('warnings', results)
            # Forcing the Internal parser on genuinely external SDOs used to
            # crash the converters dispatching on MISP labels: the objects are
            # dropped one by one, each of them reported, and no exception
            # escapes the entry function.
            results = stix_2_to_misp(
                filename, classification='internal', debug=True,
                output_dir=Path(tmp_dir), overwrite=True
            )
            self.assertEqual(results['success'], 1)
            self.assertTrue(
                any(
                    'detected as external' in warning
                    for warnings in results['warnings'].values()
                    for warning in warnings
                )
            )
            # The Campaign converter has no local error handling and the
            # Indicator has no MISP label to dispatch on: both used to escape.
            reported = '\n'.join(self._reported_messages(results['errors']))
            _, _, campaign, indicator, attribute_campaign, _ = bundle.objects
            for stix_object in (campaign, indicator, attribute_campaign):
                self.assertIn(stix_object.id, reported)

    def test_stix20_record_classification_on_external_content(self):
        self._check_record_classification_on_external_content(
            TestExternalSTIX20Bundles.get_bundle_with_domain_attributes()
        )

    def test_stix20_parse_stix_content_raises_a_catchable_error(self):
        # `parse_stix_content` called `sys.exit()` when loading failed -
        # `SystemExit` derives from `BaseException`, so a caller's
        # `except Exception` never saw it and one malformed document killed
        # the hosting process.
        from misp_stix_converter import STIXLoadingError
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'malformed.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                f.write('{"not": "a bundle"')
            with self.assertRaises(STIXLoadingError):
                self.parser.parse_stix_content(filename)

    def test_stix20_parsing_before_loading_raises_a_catchable_error(self):
        # same `sys.exit()` class of defect on the call-order guard
        from misp_stix_converter import MissingSTIXContentError
        with self.assertRaises(MissingSTIXContentError):
            self.parser.parse_stix_bundle()

    def test_stix20_entry_point_returns_error_dict_when_parsing_fails(self):
        # only the loading call was guarded - a crash in the parsing stage
        # escaped `stix_2_to_misp` as a traceback instead of the documented
        # error dict.
        from misp_stix_converter import stix_2_to_misp
        from misp_stix_converter.stix2misp.external_stix2_to_misp import (
            ExternalSTIX2toMISPParser)
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_attributes()
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'external.stix20.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                f.write(bundle.serialize())
            with patch.object(
                    ExternalSTIX2toMISPParser, 'parse_stix_bundle',
                    side_effect=RuntimeError('parser stage crash')):
                results = stix_2_to_misp(filename, output_dir=Path(tmp_dir))
        self.assertNotIn('success', results)
        self.assertTrue(
            any('parser stage crash' in error for error in results['errors'])
        )

    def test_stix20_dropped_objects_are_reported_without_debug(self):
        # objects the parser failed to load were recorded as errors, but
        # `_generate_traceback` only attached them when `debug` was set - the
        # default result was a bare `{'success': 1}` for a conversion that
        # dropped content, leaving no signal that the MISP event is an
        # incomplete rendering of the bundle.
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_attributes()
        results = self._import_bundle_with_unloadable_objects(bundle)
        self.assertTrue(
            any(
                'x-unloadable-type-0' in error
                for error in results['errors'][bundle.id]
            )
        )

    def test_stix20_debug_only_controls_the_errors_verbosity(self):
        # `debug` selects how much detail is reported, not whether failures
        # are reported at all: the default summary is deduplicated, capped -
        # a hostile bundle can produce an error per object - and names the
        # number of errors left out.
        from misp_stix_converter.abstract import _DIAGNOSTICS_LIMIT
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_attributes()
        summary = self._import_bundle_with_unloadable_objects(
            bundle, count=_DIAGNOSTICS_LIMIT
        )['errors'][bundle.id]
        detailed = self._import_bundle_with_unloadable_objects(
            bundle, count=_DIAGNOSTICS_LIMIT, debug=True
        )['errors'][bundle.id]
        self.assertGreater(len(detailed), _DIAGNOSTICS_LIMIT)
        self.assertEqual(len(summary), _DIAGNOSTICS_LIMIT + 1)
        self.assertEqual(summary[:-1], detailed[:_DIAGNOSTICS_LIMIT])
        # The tail names the remainder and nothing else: the same text is read
        # by in-memory consumers, which have no debug option to be pointed to.
        self.assertEqual(
            summary[-1],
            f'... and {len(detailed) - _DIAGNOSTICS_LIMIT} more errors'
        )

    def test_stix20_warnings_are_capped_like_errors(self):
        # A warning names the id or tag it is about, so a hostile bundle
        # produces a distinct warning per object: `diagnostics` caps them the
        # way it caps errors - the first recorded, a tail naming the rest -
        # with the totals taken before the cap. `debug` lifts both caps on the
        # entry result, which carries no totals.
        from misp_stix_converter.abstract import _DIAGNOSTICS_LIMIT
        count = _DIAGNOSTICS_LIMIT + 2
        bundle = TestExternalSTIX20Bundles.get_bundle_with_duplicate_object_ids()
        diagnostics = self._parse_bundle_with_duplicated_ids(bundle, count)
        capped = diagnostics['warnings'][bundle.id]
        self.assertEqual(len(capped), _DIAGNOSTICS_LIMIT + 1)
        self.assertEqual(capped[-1], '... and 2 more warnings')
        self.assertEqual(
            capped[:-1], self.parser.warnings[bundle.id][:_DIAGNOSTICS_LIMIT]
        )
        self.assertEqual(diagnostics['counts'], {'warnings': count, 'errors': 0})
        summary = self._import_bundle_with_duplicated_ids(bundle, count)
        self.assertEqual(summary['warnings'][bundle.id], capped)
        detailed = self._import_bundle_with_duplicated_ids(
            bundle, count, debug=True
        )
        self.assertEqual(len(detailed['warnings'][bundle.id]), count)
        self.assertEqual(
            detailed['warnings'][bundle.id][:_DIAGNOSTICS_LIMIT], capped[:-1]
        )
        for results in (summary, detailed):
            self.assertNotIn('counts', results)

    def test_stix20_repeated_errors_are_summarised_with_their_count(self):
        # deduplicating on the message alone made a bundle dropping a dozen
        # objects read exactly like one dropping a single object: most error
        # messages carry no object id, so how many times each happened is the
        # only volume signal left in the default report.
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_attributes()
        errors = self._import_bundle_with_unloadable_objects(
            bundle, count=12, distinct_types=False
        )['errors'][bundle.id]
        self.assertTrue(all('(12 times)' in error for error in errors))

    def test_stix20_content_without_objects_produces_a_meaningful_error(self):
        # the fallback loading path read `stix_content['objects']` unguarded -
        # a document without an `objects` property surfaced as the bare
        # string `'objects'`, indistinguishable from a STIX field problem.
        from misp_stix_converter import STIXLoadingError
        from misp_stix_converter.tools import load_stix2_content
        with self.assertRaises(STIXLoadingError) as context:
            load_stix2_content('{"foo": "bar"}')
        self.assertIn("no 'objects' property", str(context.exception))

    def test_stix20_fallback_object_without_id_is_located_in_the_error(self):
        # recovering the valid objects one by one indexed the invalid ones
        # with `stix_object['id']` - an object without an `id` property
        # crashed the recovery with `KeyError: 'id'` raised from inside an
        # except handler, instead of locating the object.
        from misp_stix_converter import STIXLoadingError
        from misp_stix_converter.tools import load_stix2_content
        with self.assertRaises(STIXLoadingError) as context:
            load_stix2_content(
                {
                    'type': 'bundle',
                    'id': 'bundle--4d3f5e19-9c11-42b5-9b93-6337d443f0f1',
                    'spec_version': '2.0',
                    'objects': [
                        {
                            'type': 'identity',
                            'id': 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f',
                            'created': '2020-10-25T16:22:00.000Z',
                            'modified': '2020-10-25T16:22:00.000Z',
                            'name': 'CIRCL',
                            'identity_class': 'organization'
                        },
                        {'foo': 'bar'}
                    ]
                }
            )
        error_message = str(context.exception)
        self.assertIn("'id'", error_message)
        self.assertIn('index 1', error_message)

    def test_stix20_repeated_loads_share_no_invalid_objects_state(self):
        # the `invalid_objects={}` mutable defaults shared a single dict
        # across every call that omitted the argument - attacker-supplied
        # objects accumulated for the process lifetime and references from
        # a later document resolved against an earlier, unrelated one.
        from misp_stix_converter.tools import load_stix2_content
        first_id = 'indicator--10440d97-42bb-4b17-a439-9dd5e17dd93e'
        second_id = 'indicator--b6f1a83b-6d92-40dc-83b3-e575a04a5c29'
        bundles = {
            first_id: 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
            second_id: 'bundle--6a99f66a-8d92-4653-a481-b7cbeef97e95'
        }
        _, second = (
            load_stix2_content(
                {
                    'type': 'bundle',
                    'id': bundle_id,
                    'spec_version': '2.0',
                    'objects': [
                        {
                            'type': 'identity',
                            'id': 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f',
                            'created': '2020-10-25T16:22:00.000Z',
                            'modified': '2020-10-25T16:22:00.000Z',
                            'name': 'CIRCL',
                            'identity_class': 'organization'
                        },
                        {
                            'type': 'indicator',
                            'id': indicator_id,
                            'created': '2020-10-25T16:22:00.000Z',
                            'modified': '2020-10-25T16:22:00.000Z',
                            'labels': ['malicious-activity'],
                            'pattern': 'NOT A VALID PATTERN',
                            'valid_from': '2020-10-25T16:22:00.000Z'
                        }
                    ]
                }
            ) for indicator_id, bundle_id in bundles.items()
        )
        self.parser.load_stix_bundle(second)
        self.assertIn(second_id, self.parser.invalid_objects)
        self.assertNotIn(first_id, self.parser.invalid_objects)

    def test_stix20_parser_inherits_the_invalid_objects_from_the_loader(self):
        # `load_stix2_file` populated its own `invalid_objects` dict, but
        # `load_stix_bundle` created another one when the argument was
        # omitted - the documented sequence of both calls silently lost the
        # objects the loader had recovered.
        from misp_stix_converter.tools import load_stix2_file
        from pathlib import Path
        from tempfile import TemporaryDirectory
        import json
        indicator_id = 'indicator--10440d97-42bb-4b17-a439-9dd5e17dd93e'
        stix_content = {
            'type': 'bundle',
            'id': 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
            'spec_version': '2.0',
            'objects': [
                {
                    'type': 'identity',
                    'id': 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f',
                    'created': '2020-10-25T16:22:00.000Z',
                    'modified': '2020-10-25T16:22:00.000Z',
                    'name': 'CIRCL',
                    'identity_class': 'organization'
                },
                {
                    'type': 'indicator',
                    'id': indicator_id,
                    'created': '2020-10-25T16:22:00.000Z',
                    'modified': '2020-10-25T16:22:00.000Z',
                    'labels': ['malicious-activity'],
                    'pattern': 'NOT A VALID PATTERN',
                    'valid_from': '2020-10-25T16:22:00.000Z'
                }
            ]
        }
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'invalid_indicator.stix20.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                json.dump(stix_content, f)
            bundle = load_stix2_file(filename)
        self.parser.load_stix_bundle(bundle)
        self.assertIn(indicator_id, self.parser.invalid_objects)

    def test_stix20_loading_does_not_mutate_the_caller_content(self):
        # recovering from a `spec_version` mismatch deleted the property on
        # the dict the caller passed in - a surprising side effect for a
        # function named `load`.
        from copy import deepcopy
        from misp_stix_converter.tools import load_stix2_content
        stix_content = {
            'type': 'bundle',
            'id': 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
            'spec_version': '2.0',
            'objects': [
                {
                    'type': 'indicator',
                    'id': 'indicator--10440d97-42bb-4b17-a439-9dd5e17dd93e',
                    'spec_version': '2.1',
                    'created': '2020-10-25T16:22:00.000Z',
                    'modified': '2020-10-25T16:22:00.000Z',
                    'labels': ['malicious-activity'],
                    'pattern': 'NOT A VALID PATTERN',
                    'pattern_type': 'stix',
                    'valid_from': '2020-10-25T16:22:00.000Z'
                }
            ]
        }
        original = deepcopy(stix_content)
        load_stix2_content(stix_content)
        self.assertEqual(stix_content, original)

    def test_stix20_oversized_file_is_refused_before_it_is_parsed(self):
        # Nothing checked an input size: a document was materialised in full -
        # at 2 to 7 times its size in memory - and only then looked at, so an
        # oversized document cost the conversion host the whole parse.
        from misp_stix_converter import STIXInputSizeError
        from misp_stix_converter.tools import load_stix2_file
        from misp_stix_converter.tools import stix2_loading_helpers
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_attributes()
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'oversized.stix20.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                f.write(bundle.serialize())
            with patch.object(stix2_loading_helpers.json, 'load') as json_load:
                with self.assertRaises(STIXInputSizeError) as context:
                    load_stix2_file(filename, max_size=64)
        json_load.assert_not_called()
        self.assertIn('64 bytes', str(context.exception))

    def test_stix20_oversized_content_is_refused_before_it_is_parsed(self):
        # The in-memory path is the one MISP core and the other library
        # consumers reach, so the limit cannot live on the file path alone.
        from misp_stix_converter import STIXInputSizeError
        from misp_stix_converter.tools import load_stix2_content
        from misp_stix_converter.tools import stix2_loading_helpers
        from unittest.mock import patch
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_attributes()
        with patch.object(stix2_loading_helpers.json, 'loads') as json_loads:
            with self.assertRaises(STIXInputSizeError) as context:
                load_stix2_content(bundle.serialize(), max_size=64)
        json_loads.assert_not_called()
        self.assertIn('64 bytes', str(context.exception))

    def test_stix20_input_size_limit_is_raisable_and_can_be_turned_off(self):
        from misp_stix_converter.tools import load_stix2_content
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_attributes()
        content = bundle.serialize()
        for max_size in (len(content), 0):
            self.assertEqual(
                load_stix2_content(content, max_size=max_size).id, bundle.id
            )

    def test_stix20_input_size_limit_is_counted_in_bytes(self):
        # The limit is a size in bytes, so a document is measured in bytes:
        # counting the characters of a multibyte one accepted up to 4 times the
        # limit the caller set.
        from misp_stix_converter import STIXInputSizeError
        from misp_stix_converter.tools import load_stix2_content
        content = self._stix20_content_with_a_multibyte_name()
        self.assertGreater(len(content.encode('utf-8')), len(content))
        with self.assertRaises(STIXInputSizeError):
            load_stix2_content(content, max_size=len(content))
        self.assertEqual(
            load_stix2_content(
                content, max_size=len(content.encode('utf-8'))
            ).id,
            'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda'
        )

    def _stix20_content_with_a_multibyte_name(self) -> str:
        import json
        return json.dumps(
            {
                'type': 'bundle',
                'id': 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
                'spec_version': '2.0',
                'objects': [
                    {
                        'type': 'identity',
                        'id': 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'Cliché Threat Intelligence Ünit',
                        'identity_class': 'organization'
                    }
                ]
            },
            ensure_ascii=False
        )

    def test_stix20_default_input_size_limit_is_the_documented_one(self):
        # The documented default is what a caller setting no limit of its own
        # gets - the value the README names.
        from misp_stix_converter import STIXInputSizeError
        from misp_stix_converter.tools import input_limits, load_stix2_content
        from unittest.mock import patch
        self.assertEqual(input_limits._MAX_INPUT_SIZE, 100 * 1024 * 1024)
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_attributes()
        with patch.object(input_limits, '_MAX_INPUT_SIZE', 64):
            with self.assertRaises(STIXInputSizeError):
                load_stix2_content(bundle.serialize())

    def test_stix20_parser_honours_the_input_size_limit(self):
        # MISP core converts through the parser rather than through the entry
        # functions, so the limit has to be reachable there too.
        from misp_stix_converter import STIXInputSizeError
        from pathlib import Path
        from tempfile import TemporaryDirectory
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_attributes()
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'oversized.stix20.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                f.write(bundle.serialize())
            with self.assertRaises(STIXInputSizeError) as context:
                self.parser.parse_stix_content(filename, max_size=64)
        self.assertIn('64 bytes', str(context.exception))

    def test_stix20_entry_point_reduces_the_input_path(self):
        self._check_input_path_reduction(
            TestExternalSTIX20Bundles.get_bundle_with_domain_attributes()
        )

    def test_stix20_entry_point_reports_the_input_size_limit(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_attributes()
        results = self._import_bundle_with_size_limit(bundle, 64)
        self.assertIn('errors', results)
        self.assertTrue(
            any('64 bytes' in error for error in results['errors'])
        )

    def test_stix20_content_is_deserialised_exactly_once(self):
        # A document failing the whole-bundle load was deserialised twice:
        # `stix2` read the JSON, then the recovery path read the same string
        # again - the second read of a document engineered to be expensive to
        # parse costs as much as the first.
        import json
        from misp_stix_converter.tools import load_stix2_content
        from misp_stix_converter.tools import stix2_loading_helpers
        from unittest.mock import patch
        content = json.dumps(
            {
                'type': 'bundle',
                'id': 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
                'spec_version': '2.0',
                'objects': [
                    {
                        'type': 'indicator',
                        'id': 'indicator--10440d97-42bb-4b17-a439'
                              '-9dd5e17dd93e',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'labels': ['malicious-activity'],
                        'pattern': 'NOT A VALID PATTERN',
                        'valid_from': '2020-10-25T16:22:00.000Z'
                    }
                ]
            }
        )
        with patch.object(
                stix2_loading_helpers.json, 'loads',
                wraps=json.loads) as json_loads:
            load_stix2_content(content)
        self.assertEqual(json_loads.call_count, 1)

    def _load_stix20_content_with_invalid_markings(self, *markings):
        from misp_stix_converter.tools import load_stix2_content
        return load_stix2_content(
            {
                'type': 'bundle',
                'id': 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
                'spec_version': '2.0',
                'objects': [
                    {
                        'type': 'identity',
                        'id': 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'CIRCL',
                        'identity_class': 'organization'
                    },
                    {
                        'type': 'report',
                        'id': 'report--a6ef17d6-91cb-4a05-b10b-2f045daf874c',
                        'created_by_ref': 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'MISP-STIX-Converter test event',
                        'published': '2020-10-25T16:22:00Z',
                        'labels': ['Threat-Report'],
                        'object_refs': [
                            'indicator--10440d97-42bb-4b17-a439-9dd5e17dd93e'
                        ]
                    },
                    {
                        'type': 'indicator',
                        'id': 'indicator--10440d97-42bb-4b17-a439-9dd5e17dd93e',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'labels': ['malicious-activity'],
                        'pattern': "[domain-name:value = 'circl.lu']",
                        'valid_from': '2020-10-25T16:22:00.000Z',
                        'object_marking_refs': [markings[0]['id']]
                    },
                    *markings
                ]
            }
        )

    def test_stix20_duplicate_invalid_marking_definitions_are_reported(self):
        # A Marking Definition is the one invalid object applied rather than
        # reported as a loading error: with 2 of them under one id, the last
        # one wins and the data ends up governed by a marking the sender may
        # never have sent.
        marking_id = 'marking-definition--11111111-1111-4111-8111-111111111111'
        bundle = self._load_stix20_content_with_invalid_markings(
            *self._invalid_tlp_markings(marking_id, 'white', 'red')
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        # `invalid_objects` keeps its `id -> object` shape: the marking the
        # bundle lost travels as an id, not as a second object.
        self.assertEqual(list(self.parser.invalid_objects), [marking_id])
        self._check_duplicate_invalid_marking_warning(
            marking_id, self.parser.warnings
        )
        attribute = self.parser.misp_event.attributes[0]
        self.assertEqual(
            [tag.name for tag in attribute.tags], ['tlp:red']
        )
        # recovered and applied where it is referenced: nothing for the
        # end-of-parse sweep to add
        self._check_unreferenced_invalid_object_error_absence(
            self.parser.errors
        )

    def test_stix20_marking_definition_cannot_write_a_second_tag(self):
        self._check_marking_definition_tag_grammar(
            self._load_stix20_content_with_invalid_markings(
                *self._invalid_tlp_markings(
                    'marking-definition--11111111-1111-4111-8111-111111111111',
                    self._MARKING_WRITING_A_SECOND_TAG
                )
            )
        )

    def test_stix20_unapplied_invalid_marking_definitions_are_not_reported(self):
        # A marking too broken to read governs nothing: loading it raises,
        # the object referring to it is reported as an error and lands with
        # no marking, and a duplicate that changed no marking has no stake to
        # warn about.
        marking_id = 'marking-definition--11111111-1111-4111-8111-111111111111'
        bundle = self._load_stix20_content_with_invalid_markings(
            *(
                {
                    'type': 'marking-definition', 'id': marking_id,
                    'created': '2017-01-20T00:00:00.000Z',
                    'definition_type': 'tlp'
                } for _ in range(2)
            )
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self._check_duplicate_invalid_marking_warning_absence(
            self.parser.warnings
        )
        attribute = self.parser.misp_event.attributes[0]
        self.assertEqual([tag.name for tag in attribute.tags], [])
        self.assertIn(
            attribute.uuid,
            '\n'.join(self._reported_messages(self.parser.errors))
        )

    def test_stix20_distinct_invalid_marking_definitions_are_not_reported(self):
        # Invalid markings the bundle keeps apart shadow nothing: both are
        # recovered, and each governs what refers to it.
        markings = self._invalid_tlp_markings(
            'marking-definition--11111111-1111-4111-8111-111111111111', 'white'
        ) + self._invalid_tlp_markings(
            'marking-definition--22222222-2222-4222-8222-222222222222', 'red'
        )
        bundle = self._load_stix20_content_with_invalid_markings(*markings)
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(len(self.parser.invalid_objects), 2)
        self._check_duplicate_invalid_marking_warning_absence(
            self.parser.warnings
        )
        attribute = self.parser.misp_event.attributes[0]
        self.assertEqual([tag.name for tag in attribute.tags], ['tlp:white'])

    def test_stix20_duplicate_invalid_objects_are_reported_by_type(self):
        # Any other invalid object is fetched, dropped and named by the error
        # its reference produces: 1 id, 1 reference, 1 error, duplicate or
        # not - nothing a second warning would add.
        from misp_stix_converter.tools import load_stix2_content
        indicator_id = 'indicator--10440d97-42bb-4b17-a439-9dd5e17dd93e'
        bundle = load_stix2_content(
            {
                'type': 'bundle',
                'id': 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
                'spec_version': '2.0',
                'objects': [
                    {
                        'type': 'identity',
                        'id': 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'CIRCL',
                        'identity_class': 'organization'
                    },
                    {
                        'type': 'report',
                        'id': 'report--a6ef17d6-91cb-4a05-b10b-2f045daf874c',
                        'created_by_ref': 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'MISP-STIX-Converter test event',
                        'published': '2020-10-25T16:22:00Z',
                        'labels': ['Threat-Report'],
                        'object_refs': [
                            'indicator--91ae0a21-4b7c-4c1d-9d18-b8b4e2f4a1e2',
                            indicator_id
                        ]
                    },
                    {
                        'type': 'indicator',
                        'id': 'indicator--91ae0a21-4b7c-4c1d-9d18-b8b4e2f4a1e2',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'labels': ['malicious-activity'],
                        'pattern': "[domain-name:value = 'circl.lu']",
                        'valid_from': '2020-10-25T16:22:00.000Z'
                    },
                    *(
                        {
                            'type': 'indicator', 'id': indicator_id,
                            'created': '2020-10-25T16:22:00.000Z',
                            'modified': '2020-10-25T16:22:00.000Z',
                            'labels': ['malicious-activity'],
                            'pattern': pattern,
                            'valid_from': '2020-10-25T16:22:00.000Z'
                        } for pattern in ('FIRST pattern', 'SECOND pattern')
                    )
                ]
            }
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self._check_duplicate_invalid_marking_warning_absence(
            self.parser.warnings
        )
        self.assertIn(
            indicator_id, '\n'.join(self._reported_messages(self.parser.errors))
        )

    def test_stix20_dangling_object_refs_are_reported(self):
        # A Report referencing an object the bundle does not carry produces
        # an event missing it. STIX 2.0 keeps its observable objects inside
        # their Observed Data, so an Observed Data and a Marking Definition
        # reference are what a 2.0 Report can leave dangling next to an SDO.
        dangling_refs = (
            'indicator--22222222-2222-4222-8222-222222222222',
            'marking-definition--33333333-3333-4333-8333-333333333333',
            'observed-data--44444444-4444-4444-8444-444444444444'
        )
        bundle = self._load_stix20_content_with_object_refs(*dangling_refs)
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        for object_ref in dangling_refs:
            self._check_dangling_object_ref_error(
                object_ref, self.parser.errors
            )
        # what the bundle does carry is converted all the same
        self.assertEqual(len(self.parser.misp_event.attributes), 2)

    def test_stix20_resolved_object_refs_are_not_reported(self):
        # Every reference the bundle carries an object for: nothing lost,
        # nothing to say.
        bundle = self._load_stix20_content_with_object_refs()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self._check_dangling_object_ref_error_absence(self.parser.errors)
        self.assertEqual(len(self.parser.misp_event.attributes), 2)

    def test_stix20_carried_marking_refs_are_not_reported(self):
        # A Marking Definition reference is dangling only when the bundle
        # carried no object under that id. STIX 2.0 knows no extension on a
        # marking, so the shapes a 2.0 Report can carry are an invalid
        # marking - recovered and applied where it is referenced - and a TLP
        # marking the specification defines, which it does not have to send.
        invalid_id = 'marking-definition--66666666-6666-4666-8666-666666666666'
        bundle = self._load_stix20_content_with_object_refs(
            'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9',
            carried=tuple(self._invalid_tlp_markings(invalid_id, 'white'))
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(list(self.parser.invalid_objects), [invalid_id])
        self._check_dangling_object_ref_error_absence(self.parser.errors)
        # listed by the Report but referenced by no field, the invalid
        # marking is never recovered: the end-of-parse sweep names it
        self._check_unreferenced_invalid_object_error(
            invalid_id, self.parser.errors
        )

    def test_stix20_unreferenced_invalid_objects_are_reported(self):
        # An object the library refused to load used to be reported only when
        # a reference asked for it: one nothing references converted without
        # a signal, indistinguishable from a document that never carried it.
        indicator_id = 'indicator--44444444-4444-4444-8444-444444444444'
        marking_id = 'marking-definition--55555555-5555-4555-8555-555555555555'
        bundle = self._load_stix20_content_with_object_refs(
            unlisted=(
                self._invalid_indicator(indicator_id),
                # an unreferenced Marking Definition is a loss like any other
                # type, the recovery it never went through notwithstanding
                *self._invalid_tlp_markings(marking_id, 'white')
            )
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        for object_id in (indicator_id, marking_id):
            self._check_unreferenced_invalid_object_error(
                object_id, self.parser.errors
            )
        # a loss of content the bundle did carry, not a dangling reference
        self._check_dangling_object_ref_error_absence(self.parser.errors)
        # what the bundle does carry is converted all the same
        self.assertEqual(len(self.parser.misp_event.attributes), 2)

    def test_stix20_referenced_invalid_objects_are_reported_once(self):
        # A reference to an invalid object already names it: the end-of-parse
        # sweep stays silent about a loss the reference surfaced.
        indicator_id = 'indicator--44444444-4444-4444-8444-444444444444'
        bundle = self._load_stix20_content_with_object_refs(
            carried=(self._invalid_indicator(indicator_id),)
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self._check_dangling_object_ref_error(indicator_id, self.parser.errors)
        self._check_unreferenced_invalid_object_error_absence(
            self.parser.errors
        )

    def test_stix20_reused_parser_reports_only_the_current_documents_losses(self):
        # `invalid_objects` survives on a reused parser: the sweep covers the
        # ids the loader diverted from the document just parsed, never the
        # earlier document's losses again.
        from misp_stix_converter.tools import load_stix2_content
        first_id = 'indicator--44444444-4444-4444-8444-444444444444'
        second_id = 'indicator--66666666-6666-4666-8666-666666666666'
        second_bundle_id = 'bundle--6a99f66a-8d92-4653-a481-b7cbeef97e95'
        bundles = {
            first_id: 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
            second_id: second_bundle_id
        }
        shared_invalid_objects: dict = {}
        for indicator_id, bundle_id in bundles.items():
            bundle = load_stix2_content(
                {
                    'type': 'bundle', 'id': bundle_id,
                    'spec_version': '2.0',
                    'objects': [self._invalid_indicator(indicator_id)]
                },
                invalid_objects=shared_invalid_objects
            )
            self.parser.load_stix_bundle(bundle)
            self.parser.parse_stix_bundle()
        # both documents' losses stayed in the shared dict the whole time
        self.assertIn(first_id, self.parser.invalid_objects)
        second_errors = '\n'.join(self.parser.errors[second_bundle_id])
        self.assertIn(second_id, second_errors)
        self.assertNotIn(first_id, second_errors)

    def test_stix20_prepopulated_invalid_objects_are_not_re_reported(self):
        # the loader deliberately supports a caller-prepopulated
        # `invalid_objects` dict: the entries an earlier load put there are
        # not this document's losses.
        from misp_stix_converter.tools import load_stix2_content
        earlier_id = 'indicator--44444444-4444-4444-8444-444444444444'
        indicator_id = 'indicator--66666666-6666-4666-8666-666666666666'
        bundle = load_stix2_content(
            {
                'type': 'bundle',
                'id': 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
                'spec_version': '2.0',
                'objects': [self._invalid_indicator(indicator_id)]
            },
            invalid_objects={earlier_id: self._invalid_indicator(earlier_id)}
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self._check_unreferenced_invalid_object_error(
            indicator_id, self.parser.errors
        )
        reported = '\n'.join(self._reported_messages(self.parser.errors))
        self.assertNotIn(earlier_id, reported)

    def test_stix20_bundle_with_tlp_1_0_markings(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_tlp_1_0_markings()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self._check_tlp_marking_tags(event.attributes, TLP_1_0_EXPECTED_TAGS)

    def test_stix20_bundle_with_dict_form_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_dict_form_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator, note, opinion = bundle.objects
        self._check_misp_event_features(event, report)
        self.assertEqual(self.parser.errors, {})
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self._check_dict_form_analyst_note(attribute.notes[0], note)
        self._check_dict_form_analyst_opinion(attribute.opinions[0], opinion)

    def test_stix20_bundle_with_colliding_record_uuids(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_colliding_record_uuids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator, observed_data = bundle.objects
        self._check_misp_event_features(event, report)
        indicated, observed = event.attributes
        record_uuid = indicator.id.split('--')[1]
        # Both attributes keep the uuid their STIX id yields: re-deriving one
        # of them would break the round trip, where a record converted back
        # must find the uuid it left with.
        self.assertEqual(indicated.value, 'first.example.com')
        self.assertEqual(indicated.uuid, record_uuid)
        self.assertEqual(observed.value, 'second.example.com')
        self.assertEqual(observed.uuid, record_uuid)
        self._check_uuid_collision_warning(
            record_uuid, (indicator.id, observed_data.id), self.parser.warnings
        )

    def test_stix20_bundle_with_colliding_non_rfc_record_uuids(self):
        # Both records carry the v5 replacement the sanitation registered, so
        # the warning names that uuid rather than the one the STIX ids share.
        bundle = TestExternalSTIX20Bundles.get_bundle_with_colliding_non_rfc_record_uuids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, _, indicator, observed_data = bundle.objects
        indicated, observed = event.attributes
        self.assertEqual(indicated.uuid, observed.uuid)
        self.assertNotEqual(str(indicated.uuid), indicator.id.split('--')[1])
        self._check_uuid_collision_warning(
            str(indicated.uuid), (indicator.id, observed_data.id),
            self.parser.warnings
        )

    def test_stix20_bundle_with_colliding_uuids_on_matching_values(self):
        # The Indicator and the Observed Data describe the same value, so the
        # linking merges them into one attribute: one record, one uuid.
        bundle = TestExternalSTIX20Bundles.get_bundle_with_colliding_uuids_on_matching_values()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self.assertEqual(len(event.attributes), 1)
        self.assertEqual(event.attributes[0].value, 'same.example.com')
        self._check_uuid_collision_warning_absence(self.parser.warnings)

    def test_stix20_bundle_with_vulnerability_sharing_an_indicator_uuid(self):
        # The Vulnerability becomes a Galaxy Cluster, a namespace of its own:
        # the attribute is the only record claiming the shared uuid part.
        bundle = TestExternalSTIX20Bundles.get_bundle_with_vulnerability_sharing_an_indicator_uuid()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        indicator, vulnerability = bundle.objects[2:]
        record_uuid = indicator.id.split('--')[1]
        self.assertEqual(len(event.attributes), 1)
        self.assertEqual(event.attributes[0].uuid, record_uuid)
        self.assertEqual(len(event.galaxies), 1)
        cluster = event.galaxies[0].clusters[0]
        self.assertEqual(cluster.value, vulnerability.name)
        self.assertNotEqual(str(cluster.uuid), record_uuid)
        self._check_uuid_collision_warning_absence(self.parser.warnings)

    def test_stix20_bundle_with_colliding_galaxy_cluster_uuids(self):
        # The cluster uuid derivation never includes the STIX object's type,
        # so a Malware and a Threat Actor sharing a uuid part yield 2 Galaxy
        # Clusters carrying one uuid: both stay, the collision is reported.
        bundle = TestExternalSTIX20Bundles.get_bundle_with_colliding_galaxy_cluster_uuids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, _, malware, _, threat_actor, _ = bundle.objects
        cluster_uuid = uuid5(
            UUIDv4, f"{malware.id.split('--')[1]} - {MISP_org_uuid}"
        )
        event_cluster = event.galaxies[0].clusters[0]
        attribute_cluster = event.attributes[0].galaxies[0].clusters[0]
        self.assertEqual(event_cluster.value, malware.name)
        self.assertEqual(attribute_cluster.value, threat_actor.name)
        self._assert_multiple_equal(
            event_cluster.uuid, attribute_cluster.uuid, cluster_uuid
        )
        self._check_uuid_collision_warning(
            str(cluster_uuid), (malware.id, threat_actor.id),
            self.parser.warnings
        )

    def test_stix20_bundle_with_duplicate_object_ids(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_duplicate_object_ids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, shadowed, indicator = bundle.objects
        self._check_misp_event_features(event, report)
        # Last occurrence wins: the first Indicator sharing the id is gone.
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.value, '223.166.0.0/15')
        self._check_duplicate_object_id_warning(
            shadowed.id, self.parser.warnings
        )

    def test_stix20_duplicate_object_ids_reported_in_result(self):
        from misp_stix_converter import stix_2_to_misp
        from pathlib import Path
        from tempfile import TemporaryDirectory
        bundle = TestExternalSTIX20Bundles.get_bundle_with_duplicate_object_ids()
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'duplicate_ids.stix20.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                f.write(bundle.serialize())
            results = stix_2_to_misp(filename, output_dir=Path(tmp_dir))
        self.assertEqual(results['success'], 1)
        shadowed = bundle.objects[2]
        self._check_duplicate_object_id_warning(
            shadowed.id, results['warnings']
        )

    def test_stix20_diagnostics_name_the_duplicate_object_id(self):
        # What an in-memory consumer reads: the warning the entry result
        # carries, under the bundle id, plus the totals taken before any cap -
        # distinct warnings, error occurrences - always present.
        bundle = TestExternalSTIX20Bundles.get_bundle_with_duplicate_object_ids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        diagnostics = self.parser.diagnostics()
        self.assertEqual(list(diagnostics['warnings']), [bundle.id])
        self._check_duplicate_object_id_warning(
            bundle.objects[2].id, diagnostics['warnings']
        )
        self.assertEqual(diagnostics['errors'], {})
        self.assertEqual(diagnostics['counts'], {'warnings': 1, 'errors': 0})

    def test_stix20_diagnostics_of_a_clean_bundle(self):
        # A consumer storing the Diagnostics verbatim reads the same three
        # keys whatever happened: empty buckets and zero totals, never a
        # missing key, for a bundle that recorded nothing.
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(
            self.parser.diagnostics(),
            {
                'warnings': {}, 'errors': {},
                'counts': {'warnings': 0, 'errors': 0}
            }
        )

    def test_stix20_bundle_with_event_title_and_producer(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_without_report()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(
            title='Malicious IP addresses report',
            producer='MISP Project'
        )
        event = self.parser.misp_event
        self.assertEqual(event.info, self.parser.event_title)
        self.assertEqual(
            event.tags[0]['name'],
            f'misp-galaxy:producer="{self.parser.producer}"'
        )

    def test_stix20_bundle_with_metacharacters_in_identity_name(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_metacharacters_in_identity_name()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        identity, _, _ = bundle.objects
        # The Identity name asks for a second taxonomy entry inside the tag
        # the producer is written into: what the event gets is one tag.
        self.assertEqual(
            [tag.name for tag in event.tags],
            [f'misp-galaxy:producer="{SANITISED_PRODUCER}"']
        )
        self._check_sanitised_producer_warning(
            identity.name, SANITISED_PRODUCER, self.parser.warnings
        )

    def test_stix20_bundle_with_metacharacters_in_the_only_creator_name(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_metacharacters_in_the_only_creator_name()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self.assertEqual(
            [tag.name for tag in event.tags],
            [f'misp-galaxy:producer="{SANITISED_PRODUCER}"']
        )
        self._check_sanitised_producer_warning(
            SMUGGLING_PRODUCER, SANITISED_PRODUCER, self.parser.warnings
        )

    def test_stix20_bundle_with_metacharacters_in_producer_parameter(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_without_report()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(producer=SMUGGLING_PRODUCER)
        event = self.parser.misp_event
        self.assertEqual(
            [tag.name for tag in event.tags],
            [f'misp-galaxy:producer="{SANITISED_PRODUCER}"']
        )
        self._check_sanitised_producer_warning(
            SMUGGLING_PRODUCER, SANITISED_PRODUCER, self.parser.warnings
        )

    def test_stix20_bundle_with_unusable_producer_parameter(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_without_report()
        self.parser.load_stix_bundle(bundle)
        producer = '" "'
        self.parser.parse_stix_bundle(producer=producer)
        # Nothing a tag value can be made of: the event carries no producer
        # tag at all, rather than an empty one - and never the provenance the
        # bundle claims instead of the one the parameter asked for.
        self.assertEqual(self.parser.misp_event.tags, [])
        self._check_unusable_producer_warning(producer, self.parser.warnings)

    def test_stix21_bundle_with_report_description(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_report_description()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        self._check_misp_event_features(event, report)
        self.assertEqual(event.attributes[0].uuid, indicator.id.split('--')[1])
        event_report = event.event_reports[0]
        self.assertEqual(
            event_report.uuid, uuid5(UUIDv4, f'description - {report.id}')
        )
        self.assertEqual(event_report.content, report.description)
        self.assertEqual(event_report.name, 'STIX 2.0 report description')
        self.assertEqual(event_report.timestamp, report.modified)

    ############################################################################
    #                        MISP GALAXIES IMPORT TESTS                        #
    ############################################################################

    def test_stix20_bundle_with_attack_pattern_galaxy(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_attack_pattern_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, event_ap, indicator, attribute_ap, _ = bundle.objects
        self._check_misp_event_features(event, report)
        meta = self._check_galaxy_features(event.galaxies, event_ap)
        killchain = event_ap.kill_chain_phases[0]
        self.assertEqual(
            meta['kill_chain'],
            [f'{killchain.kill_chain_name}:{killchain.phase_name}']
        )
        self.assertEqual(
            meta['external_id'],
            event_ap.external_references[0].external_id
        )
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        meta = self._check_galaxy_features(attribute.galaxies, attribute_ap)
        killchain = attribute_ap.kill_chain_phases[0]
        self.assertEqual(
            meta['kill_chain'],
            [f'{killchain.kill_chain_name}:{killchain.phase_name}']
        )
        self._populate_external_galaxy_documentation(
            galaxy=event.galaxies[0], attack_pattern=event_ap
        )

    def test_stix20_bundle_with_campaign_galaxy(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_campaign_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, event_campaign, indicator, attribute_campaign, _ = bundle.objects
        self._check_misp_event_features(event, report)
        meta = self._check_galaxy_features(event.galaxies, event_campaign)
        self.assertEqual(meta['synonyms'], event_campaign.aliases)
        self.assertEqual(meta['objective'], event_campaign.objective)
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self._check_galaxy_features(attribute.galaxies, attribute_campaign)
        self._populate_external_galaxy_documentation(
            galaxy=event.galaxies[0], campaign=event_campaign
        )

    def test_stix20_bundle_with_course_of_action_galaxy(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_course_of_action_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, event_coa, indicator, attribute_coa, _ = bundle.objects
        self._check_misp_event_features(event, report)
        meta = self._check_galaxy_features(event.galaxies, event_coa)
        self.assertEqual(
            meta['refs'],
            [reference.url for reference in event_coa.external_references]
        )
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        meta = self._check_galaxy_features(attribute.galaxies, attribute_coa)
        url, external_id = attribute_coa.external_references
        self.assertEqual(meta['refs'], [url.url])
        self.assertEqual(meta['external_id'], external_id.external_id)
        self._populate_external_galaxy_documentation(
            galaxy=event.galaxies[0], course_of_action=event_coa
        )

    def test_stix20_bundle_with_dict_form_location_galaxy(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_dict_form_location_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, event_location, indicator, attribute_location, _ = bundle.objects
        self._check_misp_event_features(event, report)
        # A Location in a STIX 2.0 Bundle is a plain dict: read through the
        # interface both forms share, it converts the way its typed 2.1
        # counterpart does. STIX 2.1 knows every type these converters take,
        # so it has no dict-form object to test the same way.
        self.assertIsInstance(event_location, dict)
        self.assertEqual(self.parser.errors, {})
        country_meta = self._check_galaxy_features(
            event.galaxies, event_location
        )
        self.assertEqual(country_meta['country'], event_location['country'])
        self.assertEqual(country_meta['region'], event_location['region'])
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertIsInstance(attribute_location, dict)
        region_meta = self._check_galaxy_features(
            attribute.galaxies, attribute_location
        )
        self.assertEqual(
            region_meta['administrative_area'],
            attribute_location['administrative_area']
        )
        self.assertEqual(region_meta['country'], attribute_location['country'])

    def test_stix20_bundle_with_intrusion_set_galaxy(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_intrusion_set_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, event_is, indicator, attribute_is, _ = bundle.objects
        self._check_misp_event_features(event, report)
        meta = self._check_galaxy_features(event.galaxies, event_is)
        self.assertEqual(meta['synonyms'], event_is.aliases)
        self.assertEqual(meta['goals'], event_is.goals)
        self.assertEqual(meta['resource_level'], event_is.resource_level)
        self.assertEqual(meta['primary_motivation'], event_is.primary_motivation)
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        meta = self._check_galaxy_features(attribute.galaxies, attribute_is)
        self.assertEqual(meta['synonyms'], attribute_is.aliases)
        self.assertEqual(meta['resource_level'], attribute_is.resource_level)
        self.assertEqual(meta['primary_motivation'], attribute_is.primary_motivation)
        self._populate_external_galaxy_documentation(
            galaxy=event.galaxies[0], intrusion_set=event_is
        )

    def test_stix20_bundle_with_malware_galaxy(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_malware_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, event_malware, indicator, attribute_malware, _ = bundle.objects
        self._check_misp_event_features(event, report)
        meta = self._check_galaxy_features(event.galaxies, event_malware)
        self.assertEqual(meta['labels'], event_malware.labels)
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        meta = self._check_galaxy_features(attribute.galaxies, attribute_malware)
        self.assertEqual(meta['labels'], attribute_malware.labels)
        self._populate_external_galaxy_documentation(
            galaxy=event.galaxies[0], malware=event_malware
        )

    def test_stix20_bundle_with_metacharacters_in_galaxy_name_as_tags(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_metacharacters_in_galaxy_name()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(galaxies_as_tags=True)
        event = self.parser.misp_event
        # The galaxy name asks for taxonomy entries of its own inside the tag
        # it is written into: what the event gets is one tag.
        tags = {tag.name for tag in event.tags}
        self.assertIn(
            f'misp-galaxy:threat-actor="{SANITISED_TAG_VALUE}"', tags
        )
        self.assertNotIn(
            f'misp-galaxy:threat-actor="{SMUGGLING_TAG_VALUE}"', tags
        )
        self._check_sanitised_tag_warning(
            SMUGGLING_TAG_VALUE, SANITISED_TAG_VALUE, self.parser.warnings
        )

    def test_stix20_bundle_with_threat_actor_galaxy(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, event_ta, indicator, attribute_ta, _ = bundle.objects
        self._check_misp_event_features(event, report)
        meta = self._check_galaxy_features(event.galaxies, event_ta)
        self.assertEqual(meta['synonyms'], event_ta.aliases)
        self.assertEqual(meta['roles'], event_ta.roles)
        self.assertEqual(meta['resource_level'], event_ta.resource_level)
        self.assertEqual(meta['primary_motivation'], event_ta.primary_motivation)
        self.assertEqual(meta['labels'], event_ta.labels)
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        meta = self._check_galaxy_features(attribute.galaxies, attribute_ta)
        self.assertEqual(meta['synonyms'], attribute_ta.aliases)
        self.assertEqual(meta['roles'], attribute_ta.roles)
        self.assertEqual(meta['resource_level'], attribute_ta.resource_level)
        self.assertEqual(meta['primary_motivation'], attribute_ta.primary_motivation)
        self.assertEqual(meta['labels'], attribute_ta.labels)
        self._populate_external_galaxy_documentation(
            galaxy=event.galaxies[0], threat_actor=event_ta
        )

    def test_stix20_bundle_with_tool_galaxy(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_tool_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, event_tool, indicator, attribute_tool, _ = bundle.objects
        self._check_misp_event_features(event, report)
        meta = self._check_galaxy_features(event.galaxies, event_tool)
        killchain = event_tool.kill_chain_phases[0]
        self.assertEqual(
            meta['kill_chain'],
            [f'{killchain.kill_chain_name}:{killchain.phase_name}']
        )
        self.assertEqual(meta['labels'], event_tool.labels)
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        meta = self._check_galaxy_features(attribute.galaxies, attribute_tool)
        self.assertEqual(
            meta['refs'], [attribute_tool.external_references[0].url]
        )
        killchain = attribute_tool.kill_chain_phases[0]
        self.assertEqual(
            meta['kill_chain'],
            [f'{killchain.kill_chain_name}:{killchain.phase_name}']
        )
        self.assertEqual(meta['labels'], attribute_tool.labels)
        self._populate_external_galaxy_documentation(
            galaxy=event.galaxies[0], tool=event_tool
        )

    def test_stix20_bundle_with_vulnerability_galaxy(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_vulnerability_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, event_vuln, indicator, attribute_vuln, _ = bundle.objects
        self._check_misp_event_features(event, report)
        meta = self._check_galaxy_features(event.galaxies, event_vuln)
        self.assertEqual(
            meta['external_id'], event_vuln.external_references[0].external_id
        )
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        meta = self._check_galaxy_features(attribute.galaxies, attribute_vuln)
        self.assertEqual(
            meta['external_id'],
            attribute_vuln.external_references[0].external_id
        )
        self._populate_external_galaxy_documentation(
            galaxy=event.galaxies[0], vulnerability=event_vuln
        )

    ############################################################################
    #                    OBSERVED DATA OBJECTS IMPORT TESTS                    #
    ############################################################################

    def _check_archive_file_object(self, misp_object, observed_data):
        self.assertEqual(misp_object.name, 'file')
        self.assertEqual(
            misp_object.uuid, uuid5(UUIDv4, f'{observed_data.id} - 0')
        )
        self.assertEqual(misp_object.timestamp, observed_data.modified)
        observable_object = observed_data.objects['0']
        comment = observable_object.extensions['archive-ext'].comment
        self.assertEqual(
            misp_object.comment,
            f'{comment} - Observed Data ID: {observed_data.id}'
        )
        self._check_archive_file_fields(
            misp_object, observable_object, f'{observed_data.id} - 0'
        )

    def _check_artifact_object(self, misp_object, observed_data, identifier=None):
        self.assertEqual(misp_object.name, 'artifact')
        self._check_misp_object_fields(misp_object, observed_data, identifier)
        object_id = observed_data.id
        if identifier is None:
            identifier = '0'
        else:
            object_id = f'{object_id} - {identifier}'
        self._check_artifact_fields(
            misp_object, observed_data.objects[identifier], object_id
        )

    def _check_as_attribute(self, attribute, observed_data, identifier=None):
        autonomous_system = observed_data.objects[identifier or '0']
        self._check_misp_object_fields(attribute, observed_data, identifier)
        self.assertEqual(attribute.type, 'AS')
        self.assertEqual(attribute.value, f'AS{autonomous_system.number}')

    def _check_as_object(
            self, misp_object, observed_data, identifier=None, indicator=None):
        self.assertEqual(misp_object.name, 'asn')
        self._check_misp_object_fields(misp_object, observed_data, identifier)
        object_id = observed_data.id
        if identifier is None:
            identifier = '0'
        else:
            object_id = f'{object_id} - {identifier}'
        self._check_as_fields(
            misp_object, observed_data.objects[identifier], object_id,
            indicator=indicator
        )

    def _check_content_ref_object(self, misp_object, observed_data, identifier=None):
        self.assertEqual(misp_object.name, 'artifact')
        self._check_misp_object_fields(misp_object, observed_data, identifier)
        object_id = observed_data.id
        if identifier is None:
            identifier = '0'
        else:
            object_id = f'{object_id} - {identifier}'
        self._check_content_ref_fields(
            misp_object, observed_data.objects[identifier], object_id
        )

    def _check_directory_object(self, misp_object, observed_data,
                                identifier=None, indicator=None):
        self.assertEqual(misp_object.name, 'directory')
        self._check_misp_object_fields(misp_object, observed_data, identifier)
        object_id = observed_data.id
        if identifier is None:
            identifier = '0'
        else:
            object_id = f'{object_id} - {identifier}'
        directory = observed_data.objects[identifier]
        accessed, created, modified = self._check_directory_fields(
            misp_object, directory, object_id, indicator=indicator
        )
        self.assertEqual(accessed, directory.accessed)
        self.assertEqual(created, directory.created)
        self.assertEqual(modified, directory.modified)

    def _check_email_address_attribute(
            self, observed_data, address, identifier=None):
        email_address = observed_data.objects[identifier or '0']
        self._check_misp_object_fields(address, observed_data, identifier)
        self.assertEqual(address.type, 'email')
        self.assertEqual(address.value, email_address.value)

    def _check_email_address_attribute_with_display_name(
            self, observed_data, address, display_name, identifier=None):
        if identifier is None:
            email_address = observed_data.objects['0']
            self._check_misp_object_fields(
                address, observed_data, f'email - {email_address.value}'
            )
            self._check_misp_object_fields(
                display_name, observed_data,
                f'email-dst-display-name - {email_address.display_name}'
            )
        else:
            email_address = observed_data.objects[identifier]
            self._check_misp_object_fields(
                address, observed_data,
                f'{identifier} - email - {email_address.value}'
            )
            self._check_misp_object_fields(
                display_name, observed_data,
                f'{identifier} - email-dst-display-name - {email_address.display_name}'
            )
        self.assertEqual(address.type, 'email')
        self.assertEqual(address.value, email_address.value)
        self.assertEqual(display_name.type, 'email-dst-display-name')
        self.assertEqual(display_name.value, email_address.display_name)

    def _check_email_artifact_object(
            self, misp_object, observed_data, artifact_id):
        self.assertEqual(misp_object.name, 'artifact')
        self._check_misp_object_fields(misp_object, observed_data, artifact_id)
        self._check_email_artifact_object_fields(
            misp_object, observed_data.objects[artifact_id],
            f'{observed_data.id} - {artifact_id}'
        )

    def _check_email_file_object(self, misp_object, observed_data, file_id):
        self.assertEqual(misp_object.name, 'file')
        self._check_misp_object_fields(misp_object, observed_data, file_id)
        self._check_email_file_object_fields(
            misp_object, observed_data.objects[file_id],
            f'{observed_data.id} - {file_id}'
        )

    def _check_email_object(self, misp_object, observed_data,
                            email_message_id, from_id, to_id, cc_id,
                            indicator=None):
        self.assertEqual(misp_object.name, 'email')
        self._check_misp_object_fields(
            misp_object, observed_data, email_message_id
        )
        object_id = f'{observed_data.id} - {email_message_id}'
        self._check_email_object_fields(
            misp_object, observed_data.objects[email_message_id],
            observed_data.objects[from_id], observed_data.objects[to_id],
            observed_data.objects[cc_id], object_id,
            f'{object_id} - {from_id}', f'{object_id} - {to_id}',
            f'{object_id} - {cc_id}', indicator=indicator
        )

    def _check_file_and_pe_objects(self, observed_data, file_object,
                                   pe_object, *sections):
        self.assertEqual(file_object.name, 'file')
        self._check_misp_object_fields(file_object, observed_data)
        observable_object = observed_data.objects['0']
        self._check_file_with_pe_fields(
            file_object, observable_object, observed_data.id
        )
        file_reference = file_object.references[0]
        self.assertEqual(file_reference.referenced_uuid, pe_object.uuid)
        self.assertEqual(file_reference.relationship_type, 'includes')
        self.assertEqual(pe_object.name, 'pe')
        self._check_misp_object_fields(
            pe_object, observed_data, 'windows-pebinary-ext'
        )
        object_id = f'{observed_data.id} - windows-pebinary-ext'
        extension = observable_object.extensions['windows-pebinary-ext']
        self._check_pe_fields(pe_object, extension, object_id)
        self.assertEqual(len(pe_object.references), len(sections))
        for reference, section in zip(pe_object.references, sections):
            self.assertEqual(reference.referenced_uuid, section.uuid)
            self.assertEqual(reference.relationship_type, 'includes')
        for index, section in enumerate(sections):
            self.assertEqual(section.name, 'pe-section')
            section_id = f'windows-pebinary-ext - sections - {index}'
            self._check_misp_object_fields(section, observed_data, section_id)
            self._check_pe_section_fields(
                section, extension.sections[index],
                f'{observed_data.id} - {section_id}'
            )

    def _check_file_directory_object(self, misp_object, observed_data, object_id):
        self.assertEqual(misp_object.name, 'directory')
        self._check_misp_object_fields(misp_object, observed_data, object_id)
        directory = observed_data.objects[object_id]
        self.assertEqual(len(misp_object.attributes), 1)
        path_attribute = misp_object.attributes[0]
        self.assertEqual(path_attribute.type, 'text')
        self.assertEqual(path_attribute.object_relation, 'path')
        self.assertEqual(path_attribute.value, directory.path)
        self.assertEqual(
            path_attribute.uuid,
            uuid5(
                UUIDv4,
                f'{observed_data.id} - {object_id} - path - {path_attribute.value}'
            )
        )

    def _check_file_object(self, misp_object, observed_data, identifier=None,
                           indicator=None):
        self.assertEqual(misp_object.name, 'file')
        self._check_misp_object_fields(misp_object, observed_data, identifier)
        object_id = observed_data.id
        if identifier is None:
            identifier = '0'
        else:
            object_id = f'{object_id} - {identifier}'
        self._check_file_fields(
            misp_object, observed_data.objects[identifier], object_id,
            indicator=indicator
        )

    def _check_generic_attribute(
            self, observed_data, attribute, attribute_type,
            identifier=None, feature='value'):
        observable_object = observed_data.objects[identifier or '0']
        self._check_misp_object_fields(attribute, observed_data, identifier)
        self.assertEqual(attribute.type, attribute_type)
        self.assertEqual(attribute.value, getattr(observable_object, feature))

    def _check_misp_object_fields(self, misp_object, observed_data, identifier=None):
        if identifier is None:
            self.assertEqual(misp_object.uuid, observed_data.id.split('--')[1])
        else:
            self.assertEqual(
                misp_object.uuid,
                uuid5(UUIDv4, f'{observed_data.id} - {identifier}')
            )
            self.assertEqual(
                misp_object.comment, f'Observed Data ID: {observed_data.id}'
            )
        if not (observed_data.modified == observed_data.first_observed == observed_data.last_observed):
            self.assertEqual(misp_object.first_seen, observed_data.first_observed)
            self.assertEqual(misp_object.last_seen, observed_data.last_observed)
        self.assertEqual(misp_object.timestamp, observed_data.modified)

    def _check_network_traffic_fields(
            self, attributes, network_traffic, src_ip, dst_ip,
            object_id, src_ip_id, dst_ip_id, indicator=None):
        src_port, dst_port, src_return, dst_return, *protocols, ip_src, ip_dst = attributes
        pattern = self._get_compiled_pattern(indicator) if indicator is not None else {}
        pattern_values = [value[-1] for value in pattern.get('network-traffic', [])]

        self._assert_multiple_equal(src_port.type, dst_port.type, 'port')
        self.assertEqual(src_port.object_relation, 'src_port')
        self.assertEqual(src_port.value, network_traffic.src_port)
        self.assertFalse(src_port.to_ids)
        self.assertEqual(src_port.uuid, uuid5(UUIDv4, f'{object_id} - src_port - {src_port.value}'))
        self.assertEqual(dst_port.object_relation, 'dst_port')
        self.assertEqual(dst_port.value, network_traffic.dst_port)
        if dst_port.value in pattern_values:
            self.assertTrue(dst_port.to_ids)
            expected_uuid = uuid5(
                UUIDv4,
                f'{indicator.id} - {object_id} - dst_port - {dst_port.value}'
            )
        else:
            self.assertFalse(dst_port.to_ids)
            expected_uuid = uuid5(
                UUIDv4, f'{object_id} - dst_port - {dst_port.value}'
            )

        # Check protocols
        for attr, protocol in zip(protocols, network_traffic.protocols):
            self.assertEqual(attr.type, 'text')
            self.assertEqual(attr.object_relation, 'protocol')
            self.assertEqual(attr.value, protocol.upper())
            if protocol in pattern_values:
                self.assertTrue(attr.to_ids)
                expected_uuid = uuid5(
                    UUIDv4,
                    f'{indicator.id} - {object_id} - {attr.object_relation} - {attr.value}'
                )
            else:
                self.assertFalse(attr.to_ids)
                expected_uuid = uuid5(
                    UUIDv4, f'{object_id} - {attr.object_relation} - {attr.value}'
                )
            self.assertEqual(attr.uuid, expected_uuid)

        # Check src and dst references
        self.assertEqual(ip_src.type, 'ip-src')
        self.assertEqual(ip_src.object_relation, 'src_ip')
        self.assertEqual(ip_src.value, src_ip.value)
        self.assertFalse(ip_src.to_ids)
        self.assertEqual(
            ip_src.uuid,
            uuid5(
                UUIDv4, f'{object_id} - {src_ip_id} - src_ip - {src_ip.value}'
            )
        )
        self.assertEqual(ip_dst.type, 'ip-dst')
        self.assertEqual(ip_dst.object_relation, 'dst_ip')
        self.assertEqual(ip_dst.value, dst_ip.value)
        if dst_ip.value in pattern_values:
            self.assertTrue(ip_dst.to_ids)
            self.assertEqual(
                ip_dst.uuid,
                uuid5(
                    UUIDv4,
                    f'{indicator.id} - {object_id} - {dst_ip_id} - dst_ip - {dst_ip.value}'
                )
            )
        else:
            self.assertFalse(ip_dst.to_ids)
            self.assertEqual(
                ip_dst.uuid,
                uuid5(
                    UUIDv4, f'{object_id} - {dst_ip_id} - dst_ip - {dst_ip.value}'
                )
            )
        return src_return, dst_return

    def _check_network_traffic_object_with_packet_counts(
            self, misp_object, observed_data, network_traffic_id,
            src_ip_id, dst_ip_id, attributes_count, indicator=None):
        self.assertEqual(misp_object.name, 'network-traffic')
        self._check_misp_object_fields(misp_object, observed_data,  network_traffic_id)
        network_traffic = observed_data.objects[network_traffic_id]
        attributes = misp_object.attributes
        self.assertEqual(len(attributes), attributes_count)
        object_id = f'{observed_data.id} - {network_traffic_id}'
        src_packets, dst_packets = self._check_network_traffic_fields(
            attributes, network_traffic, observed_data.objects[src_ip_id],
            observed_data.objects[dst_ip_id], object_id, src_ip_id, dst_ip_id,
            indicator=indicator
        )
        self.assertEqual(src_packets.type, 'counter')
        self.assertEqual(src_packets.object_relation, 'src_packets')
        self.assertEqual(src_packets.value, network_traffic.src_packets)
        self.assertEqual(
            src_packets.uuid,
            uuid5(UUIDv4, f'{object_id} - src_packets - {src_packets.value}')
        )
        self.assertEqual(dst_packets.type, 'counter')
        self.assertEqual(dst_packets.object_relation, 'dst_packets')
        self.assertEqual(dst_packets.value, network_traffic.dst_packets)
        self.assertEqual(
            dst_packets.uuid,
            uuid5(UUIDv4, f'{object_id} - dst_packets - {dst_packets.value}')
        )

    def _check_network_traffic_object_with_packet_sizes(
            self, misp_object, observed_data, network_traffic_id,
            src_ip_id, dst_ip_id, attributes_count, indicator=None):
        self.assertEqual(misp_object.name, 'network-traffic')
        self._check_misp_object_fields(misp_object, observed_data, network_traffic_id)
        network_traffic = observed_data.objects[network_traffic_id]
        attributes = misp_object.attributes
        self.assertEqual(len(attributes), attributes_count)
        object_id = f'{observed_data.id} - {network_traffic_id}'
        src_bytes, dst_bytes = self._check_network_traffic_fields(
            attributes, network_traffic, observed_data.objects[src_ip_id],
            observed_data.objects[dst_ip_id], object_id, src_ip_id, dst_ip_id,
            indicator=indicator
        )
        self.assertEqual(src_bytes.type, 'size-in-bytes')
        self.assertEqual(src_bytes.object_relation, 'src_byte_count')
        self.assertEqual(src_bytes.value, network_traffic.src_byte_count)
        self.assertEqual(
            src_bytes.uuid,
            uuid5(UUIDv4, f'{object_id} - src_byte_count - {src_bytes.value}')
        )
        self.assertEqual(dst_bytes.type, 'size-in-bytes')
        self.assertEqual(dst_bytes.object_relation, 'dst_byte_count')
        self.assertEqual(dst_bytes.value, network_traffic.dst_byte_count)
        self.assertEqual(
            dst_bytes.uuid,
            uuid5(UUIDv4, f'{object_id} - dst_byte_count - {dst_bytes.value}')
        )

    def _check_registry_key_object(
            self, misp_object, observed_data, *values, identifier=None,
            indicator=None):
        self.assertEqual(misp_object.name, 'registry-key')
        self._check_misp_object_fields(misp_object, observed_data, identifier)
        object_id = observed_data.id
        if identifier is None:
            identifier = '0'
        else:
            object_id = f'{observed_data.id} - {identifier}'
        registry_key = observed_data.objects[identifier]
        if values:
            modified = self._check_registry_key_fields(
                misp_object, registry_key, object_id, indicator=indicator
            )
            for index, value_object in enumerate(values):
                self.assertEqual(value_object.name, 'registry-key-value')
                self._check_misp_object_fields(
                    value_object, observed_data,
                    f'{identifier} - values - {index}'
                )
                self._check_registry_key_value_fields(
                    value_object, registry_key['values'][index],
                    f'{object_id} - values - {index}'
                )
        else:
            modified = self._check_registry_key_with_values_fields(
                misp_object, registry_key, object_id
            )
        self.assertEqual(modified.value, registry_key.modified)

    def _check_software_object(self, misp_object, observed_data, identifier,
                               indicator=None):
        self.assertEqual(misp_object.name, 'software')
        self._check_misp_object_fields(misp_object, observed_data, identifier)
        object_id = f'{observed_data.id} - {identifier}'
        self._check_software_fields(
            misp_object, observed_data.objects[identifier], object_id,
            indicator=indicator
        )

    def _check_x509_object(self, misp_object, observed_data, identifier=None,
                           indicator=None):
        self.assertEqual(misp_object.name, 'x509')
        self._check_misp_object_fields(misp_object, observed_data, identifier)
        object_id = observed_data.id
        if identifier is None:
            identifier = '0'
        else:
            object_id = f'{object_id} - {identifier}'
        self._check_x509_fields(
            misp_object, observed_data.objects[identifier], object_id,
            indicator=indicator
        )

    def test_stix20_bundle_with_artifact_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_artifact_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2 = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects
        self._check_artifact_object(multiple1, observed_data1, '0')
        self._check_misp_object_fields(multiple2, observed_data1, '1')
        self._check_artifact_with_url_fields(
            multiple2, observed_data1.objects['1'], f'{observed_data1.id} - 1'
        )
        self._check_artifact_object(single, observed_data2)
        self._populate_ext_observed_data_documentation(
            misp_object=single, observed_data=observed_data2
        )

    def test_stix20_bundle_with_as_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_as_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, observed_data3 = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 4)
        m_object, s_object, m_attribute, s_attribute = misp_content
        self._check_as_object(m_object, observed_data1, '0')
        self._check_as_object(s_object, observed_data2)
        self._check_as_attribute(m_attribute, observed_data1, '1')
        self._check_as_attribute(s_attribute, observed_data3)
        self._populate_ext_observed_data_documentation(
            misp_object=s_object, observed_data=observed_data2
        )
        self._populate_ext_observed_data_documentation(
            attribute=s_attribute, observed_data=observed_data3
        )

    def test_stix20_bundle_with_dict_form_location_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_dict_form_geolocation_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, location = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        # A Location in a STIX 2.0 Bundle is a plain dict: the fields deciding
        # it is a geolocation object rather than a galaxy are read through the
        # interface both forms share, so it converts the way its typed 2.1
        # counterpart does - a 2.0 only case, as the dict-form location galaxy
        # test states.
        self.assertEqual(self.parser.errors, {})
        self.assertEqual(len(misp_content), 1)
        self._check_dict_form_geolocation_object(misp_content[0], location)

    def test_stix20_bundle_with_dict_form_malware_analysis_object(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_dict_form_malware_analysis_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, malware_analysis, sample = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        # A Malware Analysis in a STIX 2.0 Bundle is a plain dict too - a 2.0
        # only case, as the dict-form location galaxy test states.
        self.assertEqual(self.parser.errors, {})
        self.assertEqual(len(misp_content), 2)
        analysis_object, file_object = misp_content
        self._check_dict_form_malware_analysis_object(
            analysis_object, malware_analysis
        )
        # The sample is built by the sample converter, which reads the
        # timeline of the dict-form analysis it was handed
        self.assertEqual(len(analysis_object.references), 1)
        reference = analysis_object.references[0]
        self.assertEqual(reference.relationship_type, 'analyses')
        self.assertEqual(reference.referenced_uuid, file_object.uuid)
        self.assertEqual(file_object.name, 'file')
        self.assertEqual(file_object.uuid, sample.id.split('--')[1])
        self.assertEqual(
            file_object.timestamp,
            self._dict_form_timestamp(malware_analysis['modified'])
        )
        md5, filename, size = file_object.attributes
        self.assertEqual(md5.value, sample.hashes['MD5'])
        self.assertEqual(filename.value, sample.name)
        self.assertEqual(size.value, sample.size)

    def test_stix20_bundle_with_directory_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_directory_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2 = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 3)
        single_directory, directory, referenced_directory = misp_objects
        self._check_directory_object(single_directory, observed_data1)
        self._check_directory_object(directory, observed_data2, '0')
        self._check_directory_object(referenced_directory, observed_data2, '1')
        reference = directory.references[0]
        self._assert_multiple_equal(
            reference.referenced_uuid,
            referenced_directory.uuid,
            uuid5(UUIDv4, f'{observed_data2.id} - 1')
        )
        self.assertEqual(reference.relationship_type, 'contains')
        self._populate_ext_observed_data_documentation(
            misp_object=single_directory, observed_data=observed_data1
        )

    def test_stix20_bundle_with_domain_attributes(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(bundle)
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2 = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 3)
        m_domain1, m_domain2, s_domain = attributes
        self._check_generic_attribute(observed_data1, m_domain1, 'domain', '0')
        self._check_generic_attribute(observed_data1, m_domain2, 'domain', '1')
        self._check_generic_attribute(observed_data2, s_domain, 'domain')
        self._populate_ext_observed_data_documentation(
            attribute=s_domain, observed_data=observed_data2
        )

    def test_stix20_bundle_with_domain_ip_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_ip_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        domain_ip_object, domain_object = misp_objects
        self._assert_multiple_equal(
            domain_ip_object.name, domain_object.name, 'domain-ip')
        self._check_misp_object_fields(domain_ip_object, observed_data, '0')
        object_id = f'{observed_data.id} - 0'
        self._check_domain_ip_fields(
            domain_ip_object, *list(observed_data.objects.values())[:-1],
            object_id, f'{object_id} - 1', f'{object_id} - 2'
        )
        self._check_misp_object_fields(domain_object, observed_data, '3')
        object_id = f'{observed_data.id} - 3'
        self.assertEqual(len(domain_object.attributes), 1)
        domain = observed_data.objects['3']
        domain_attribute = domain_object.attributes[0]
        self._assert_multiple_equal(
            domain_attribute.type, domain_attribute.object_relation, 'domain'
        )
        self.assertEqual(domain_attribute.value, domain.value)
        self.assertEqual(domain_attribute.uuid, uuid5(UUIDv4, f'{object_id} - domain - {domain.value}'))
        self.assertEqual(len(domain_object.references), 1)
        resolving_reference = domain_object.references[0]
        self.assertEqual(resolving_reference.referenced_uuid, domain_ip_object.uuid)
        self.assertEqual(resolving_reference.relationship_type, 'alias-of')
        self._populate_ext_observed_data_documentation(
            misp_object=domain_ip_object, observed_data=observed_data
        )

    def test_stix20_bundle_with_email_address_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_email_address_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, observed_data3 = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 6)
        mm_address, mm_display_name, ms_address, sm_address, sm_display_name, ss_address = attributes
        self._check_email_address_attribute_with_display_name(
            observed_data1, mm_address, mm_display_name, '0'
        )
        self._check_email_address_attribute(observed_data1, ms_address, '1')
        self._check_email_address_attribute_with_display_name(
            observed_data2, sm_address, sm_display_name
        )
        self._check_email_address_attribute(observed_data3, ss_address)
        self._populate_ext_observed_data_documentation(
            attribute=ss_address, observed_data=observed_data3
        )

    def test_stix20_bundle_with_email_message_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_email_message_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 3)
        email_object, artifact_object, file_object = misp_objects
        self._check_email_object(email_object, observed_data, '0', '1', '2', '3')
        email_references = email_object.references
        self.assertEqual(len(email_references), 2)
        artifact_reference, file_reference = email_references
        self.assertEqual(artifact_reference.referenced_uuid, artifact_object.uuid)
        self.assertEqual(artifact_reference.relationship_type, 'contains')
        self.assertEqual(file_reference.referenced_uuid, file_object.uuid)
        self.assertEqual(file_reference.relationship_type, 'contains')
        self._check_email_artifact_object(artifact_object, observed_data, '4')
        self._check_email_file_object(file_object, observed_data, '5')
        self._populate_ext_observed_data_documentation(
            misp_object=email_object, observed_data=observed_data
        )

    def test_stix20_bundle_with_file_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_file_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, observed_data3 = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 13)
        file1, directory1, artifact1, zip_file, file2, directory2, artifact2, file3, pe, *sections = misp_objects
        self._check_file_object(file1, observed_data1, '0')
        self._check_file_directory_object(directory1, observed_data1, '1')
        self._check_content_ref_object(artifact1, observed_data1, '2')
        self._check_file_object_references(file1, directory1, artifact1)
        self._check_archive_file_object(zip_file, observed_data2)
        self._check_archive_object_references(zip_file, file2, directory2)
        self._check_file_object(file2, observed_data2, '1')
        self._check_file_directory_object(directory2, observed_data2, '2')
        self._check_content_ref_object(artifact2, observed_data2, '3')
        self.assertEqual(len(file2.references), 1)
        file_reference = file2.references[0]
        self.assertEqual(file_reference.referenced_uuid, directory2.uuid)
        self.assertEqual(file_reference.relationship_type, 'contained-in')
        self.assertEqual(len(artifact2.references), 1)
        artifact_reference = artifact2.references[0]
        self.assertEqual(artifact_reference.referenced_uuid, file2.uuid)
        self.assertEqual(artifact_reference.relationship_type, 'content-of')
        self._check_file_and_pe_objects(observed_data3, file3, pe, *sections)
        self._populate_ext_observed_data_documentation(
            misp_object=file1, observed_data=observed_data1
        )

    def test_stix20_bundle_with_file_object_with_unmapped_hashes(self):
        # A hash name outside the vocabulary is valid STIX: the file and its
        # PE section keep it beside their other hashes
        bundle = TestExternalSTIX20Bundles.get_bundle_with_file_object_with_unmapped_hashes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        _, report, observed_data = bundle.objects
        file_object, pe_object, section, *_ = self._check_misp_event_features(
            self.parser.misp_event, report
        )
        self.assertEqual(
            (file_object.name, pe_object.name, section.name),
            ('file', 'pe', 'pe-section')
        )
        observable = observed_data.objects['0']
        extension = observable.extensions['windows-pebinary-ext']
        self._check_unmapped_hashes(
            (file_object, section),
            (observable.hashes, extension.sections[0].hashes),
            observed_data.id, self.parser.warnings
        )
        self.assertEqual(dict(self.parser.errors), {})

    def test_stix20_bundle_with_identity_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_identity_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, identity = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 1)
        misp_object = misp_content[0]
        self.assertEqual(misp_object.name, 'identity')
        self.assertEqual(misp_object.uuid, identity.id.split('--')[1])
        name_attribute, class_attribute = misp_object.attributes
        self.assertEqual(name_attribute.object_relation, 'name')
        self.assertEqual(name_attribute.value, identity.name)
        self.assertEqual(class_attribute.object_relation, 'identity_class')
        self.assertEqual(class_attribute.value, identity.identity_class)
        self._populate_ext_sdo_documentation(
            misp_object=misp_object, stix_object=identity, source='Identity'
        )

    def test_stix20_bundle_with_sector_galaxy(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_sector_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, identity = bundle.objects
        self._check_misp_event_features(event, report)
        self.assertEqual(len(event.galaxies), 1)
        galaxy = event.galaxies[0]
        self.assertEqual(galaxy.type, 'sector')
        self._check_shipped_galaxy(galaxy, 'sector')
        self.assertEqual(len(galaxy.clusters), 1)
        cluster = galaxy.clusters[0]
        self.assertEqual(cluster.type, 'sector')
        self.assertEqual(cluster.value, identity.name)
        self.assertEqual(
            cluster.uuid,
            uuid5(UUIDv4, f"{identity.id.split('--')[1]} - {MISP_org_uuid}")
        )
        self.assertNotIn('spec_version', cluster.meta)
        self._populate_external_galaxy_documentation(
            galaxy=galaxy, identity=identity
        )

    def test_stix20_bundle_with_ip_address_attributes(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_ip_address_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(bundle)
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2 = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 3)
        m_ip1, m_ip2, s_ip = attributes
        self._check_generic_attribute(observed_data1, m_ip1, 'ip-dst', '0')
        self._check_generic_attribute(observed_data1, m_ip2, 'ip-dst', '1')
        self._check_generic_attribute(observed_data2, s_ip, 'ip-dst')
        self._populate_ext_observed_data_documentation(
            attribute=s_ip, observed_data=observed_data2
        )

    def test_stix20_bundle_with_mac_address_attributes(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_mac_address_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(bundle)
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2 = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 3)
        m_mac1, m_mac2, s_mac = attributes
        self._check_generic_attribute(
            observed_data1, m_mac1, 'mac-address', '0'
        )
        self._check_generic_attribute(
            observed_data1, m_mac2, 'mac-address', '1'
        )
        self._check_generic_attribute(observed_data2, s_mac, 'mac-address')
        self._populate_ext_observed_data_documentation(
            attribute=s_mac, observed_data=observed_data2
        )

    def test_stix20_bundle_with_mutex_attributes(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_mutex_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(bundle)
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2 = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 3)
        m_mutex1, m_mutex2, s_mutex = attributes
        self._check_generic_attribute(
            observed_data1, m_mutex1, 'mutex', '0', 'name'
        )
        self._check_generic_attribute(
            observed_data1, m_mutex2, 'mutex', '1', 'name'
        )
        self._check_generic_attribute(
            observed_data2, s_mutex, 'mutex', feature='name'
        )
        self._populate_ext_observed_data_documentation(
            attribute=s_mutex, observed_data=observed_data2
        )

    def test_stix20_bundle_with_network_socket_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_network_socket_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(dict(self.parser.errors), {})
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 1)
        misp_object = misp_objects[0]
        self.assertEqual(misp_object.name, 'network-socket')
        self._check_misp_object_fields(misp_object, observed_data, '2')
        attributes = misp_object.attributes
        self.assertEqual(
            [
                (attribute.type, attribute.object_relation, attribute.value)
                for attribute in attributes
            ],
            [
                ('port', 'src-port', 8080),
                ('port', 'dst-port', 80),
                ('datetime', 'first-packet-seen',
                 datetime(2020, 10, 25, 16, 22, tzinfo=timezone.utc)),
                ('datetime', 'last-packet-seen',
                 datetime(2020, 10, 25, 16, 23, tzinfo=timezone.utc)),
                ('size-in-bytes', 'src-bytes-count', 35779),
                ('size-in-bytes', 'dst-bytes-count', 935750),
                ('counter', 'src-packets-count', 14356),
                ('counter', 'dst-packets-count', 14357),
                ('text', 'protocol', 'TCP'),
                ('text', 'address-family', 'AF_INET'),
                ('text', 'domain-family', 'PF_INET'),
                ('text', 'socket-type', 'SOCK_STREAM'),
                ('text', 'state', 'blocking'),
                ('text', 'state', 'listening'),
                ('ip-src', 'ip-src', '198.51.100.2'),
                ('mac-address', 'mac-dst', '00:2b:a0:4f:cc:7f')
            ]
        )
        object_id = f'{observed_data.id} - 2'
        prefixes = (
            *(object_id,) * 9, *(f'{object_id} - socket-ext',) * 5,
            f'{object_id} - 0', f'{object_id} - 1'
        )
        for attribute, prefix in zip(attributes, prefixes):
            self.assertFalse(attribute.to_ids)
            self.assertEqual(
                attribute.uuid,
                uuid5(
                    UUIDv4,
                    f'{prefix} - {attribute.object_relation} - {attribute.value}'
                )
            )
        self._populate_ext_observed_data_documentation(
            misp_object=misp_object, observed_data=observed_data
        )

    def test_stix20_bundle_with_network_traffic_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_network_traffic_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2 = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 5)
        nt1, nt2, nt3, artifact, nt4 = misp_objects
        self._check_network_traffic_object_with_packet_sizes(
            nt1, observed_data1, '3', '0', '1', 8
        )
        self.assertEqual(len(nt1.references), 1)
        encapsulates1 = nt1.references[0]
        self.assertEqual(encapsulates1.referenced_uuid, nt2.uuid)
        self._check_network_traffic_object_with_packet_counts(
            nt2, observed_data1, '4', '0', '2', 9
        )
        self.assertEqual(len(nt2.references), 1)
        encapsulated1 = nt2.references[0]
        self.assertEqual(encapsulated1.referenced_uuid, nt1.uuid)
        self._check_network_traffic_object_with_packet_sizes(
            nt3, observed_data2, '3', '0', '1', 9
        )
        self.assertEqual(len(nt3.references), 2)
        payload_ref, encapsulates2 = nt3.references
        self.assertEqual(encapsulates2.referenced_uuid, nt4.uuid)
        self.assertEqual(payload_ref.referenced_uuid, artifact.uuid)
        self.assertEqual(payload_ref.relationship_type, 'source-sent')
        self._check_misp_object_fields(artifact, observed_data2, '5')
        self._check_payload_object_fields(
            artifact, observed_data2.objects['5'], f'{observed_data2.id} - 5'
        )
        self._check_network_traffic_object_with_packet_counts(
            nt4, observed_data2, '4', '1', '2', 10
        )
        self.assertEqual(len(nt4.references), 2)
        payload_ref, encapsulated2 = nt4.references
        self.assertEqual(encapsulated2.referenced_uuid, nt3.uuid)
        self._assert_multiple_equal(
            encapsulates1.relationship_type,
            encapsulates2.relationship_type,
            'encapsulates'
        )
        self._assert_multiple_equal(
            encapsulated1.relationship_type,
            encapsulated2.relationship_type,
            'encapsulated-by'
        )
        self._populate_ext_observed_data_documentation(
            misp_object=nt1, observed_data=observed_data1
        )

    def test_stix20_bundle_with_process_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_process_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2 = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 6)
        multiple, image1, parent, child, image2, single = misp_objects
        self._assert_multiple_equal(
            multiple.name, parent.name, child.name, single.name, 'process'
        )
        self._assert_multiple_equal(image1.name, image2.name, 'file')

        self._check_misp_object_fields(multiple, observed_data1, '0')
        self._check_process_multiple_fields(
            multiple, observed_data1.objects['0'], f'{observed_data1.id} - 0'
        )

        self._check_misp_object_fields(image1, observed_data1, '4')
        self._check_process_image_reference_fields(
            image1, observed_data1.objects['4'], f'{observed_data1.id} - 4'
        )

        self._check_misp_object_fields(parent, observed_data1, '1')
        self._check_process_parent_fields(
            parent, observed_data1.objects['1'], f'{observed_data1.id} - 1'
        )

        self._check_misp_object_fields(child, observed_data1, '3')
        self._check_process_child_fields(
            child, observed_data1.objects['3'], f'{observed_data1.id} - 3'
        )

        self._check_misp_object_fields(image2, observed_data1, '2')
        self._check_process_image_reference_fields(
            image2, observed_data1.objects['2'], f'{observed_data1.id} - 2'
        )

        self._check_misp_object_fields(single, observed_data2)
        self._check_process_single_fields(
            single, observed_data2.objects['0'], observed_data2.id
        )

        self._check_process_object_references(
            multiple, parent, child, image1, image2
        )
        self._populate_ext_observed_data_documentation(
            misp_object=single, observed_data=observed_data2
        )

    def test_stix20_bundle_with_registry_key_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_registry_key_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2 = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 6)
        multiple1, multiple2, value1, value2, creator_user, single = misp_objects
        self._check_registry_key_object(multiple1, observed_data1, identifier='0')
        self._check_registry_key_object(
            multiple2, observed_data1, value1, value2, identifier='1'
        )
        self._check_registry_key_object(single, observed_data2)
        self._check_misp_object_fields(creator_user, observed_data1, '2')
        self._check_creator_user_fields(
            creator_user, observed_data1.objects['2'],
            f'{observed_data1.id} - 2'
        )
        self.assertEqual(len(creator_user.references), 1)
        reference = creator_user.references[0]
        self.assertEqual(reference.referenced_uuid, multiple2.uuid)
        self.assertEqual(reference.relationship_type, 'creates')
        self._check_registry_key_object(single, observed_data2)
        self._populate_ext_observed_data_documentation(
            misp_object=single, observed_data=observed_data2
        )

    def test_stix20_bundle_with_software_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_software_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2 = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects
        self._check_software_object(multiple1, observed_data1, '0')
        self._check_software_object(multiple2, observed_data1, '1')
        self._check_misp_object_fields(single, observed_data2)
        self._check_software_with_swid_fields(
            single, observed_data2.objects['0'], observed_data2.id
        )
        self._populate_ext_observed_data_documentation(
            misp_object=single, observed_data=observed_data2
        )

    def test_stix20_bundle_with_url_attributes(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_url_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(bundle)
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2 = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 3)
        m_url1, m_url2, s_url = attributes
        self._check_generic_attribute(observed_data1, m_url1, 'url', '0')
        self._check_generic_attribute(observed_data1, m_url2, 'url', '1')
        self._check_generic_attribute(observed_data2, s_url, 'url')
        self._populate_ext_observed_data_documentation(
            attribute=s_url, observed_data=observed_data2
        )

    def test_stix20_bundle_with_user_account_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_user_account_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2 = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects
        self._assert_multiple_equal(
            multiple1.name, multiple2.name, single.name, 'user-account'
        )
        self._check_misp_object_fields(multiple1, observed_data1, '0')
        self.assertEqual(len(multiple1.attributes), 11)
        user_account = observed_data1.objects['0']
        object_id = f'{observed_data1.id} - 0'
        self._check_user_account_fields(
            multiple1.attributes[:7], user_account, object_id
        )
        self._check_user_account_timeline_fields(
            multiple1.attributes[7:-1], user_account, object_id
        )
        password_last_changed = multiple1.attributes[-1]
        self.assertEqual(
            password_last_changed.object_relation, 'password_last_changed'
        )
        self.assertEqual(
            password_last_changed.value, user_account.password_last_changed
        )
        self.assertEqual(
            password_last_changed.uuid,
            uuid5(
                UUIDv4,
                f'{object_id} - password_last_changed'
                f' - {password_last_changed.value}'
            )
        )
        self._check_misp_object_fields(multiple2, observed_data1, '1')
        self._check_user_account_twitter_fields(
            multiple2, observed_data1.objects['1'], f'{observed_data1.id} - 1'
        )
        self._check_misp_object_fields(single, observed_data2)
        self.assertEqual(len(single.attributes), 11)
        user_account = observed_data2.objects['0']
        self._check_user_account_fields(
            single.attributes[:7], user_account, observed_data2.id
        )
        self._check_user_account_extension_fields(
            single.attributes[7:], user_account.extensions['unix-account-ext'],
            observed_data2.id
        )
        self._populate_ext_observed_data_documentation(
            misp_object=single, observed_data=observed_data2
        )

    def test_stix20_bundle_with_wrapped_observable_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_wrapped_observable_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        (artifact1, artifact2, artifact3,
         AS1, AS2, AS3, AS4,
         directory1, directory2, directory3,
         domain1, domain2, domain3,
         domain4, ipv4_1, ipv6_1, domain5,
         email_addr1, email_addr2, email_addr3, email_addr4,
         email_message, email_addr5, email_addr6, email_addr7, artifact4, file1,
         file2, directory4, artifact5, file3, file4, directory5, artifact6, file5,
         ipv4_2, ipv6_2, ipv4_3,
         mac1, mac2, mac3,
         mutex1, mutex2, mutex3,
         ipv4_4, ipv4_5, ipv4_6, nt1, nt2, ipv4_7, ipv4_8, ipv4_9, nt3, nt4, artifact7,
         process1, process2, file6, process3, file7, process4,
         regkey1, regkey2, user1, regkey3,
         software1, software2, software3,
         url1, url2, url3,
         user_account2, user_account3, user_account4,
         x509_cert1, x509_cert2, x509_cert3) = observed_data.objects.keys()
        (ntObj1, ntObj2, ntObj3, artifactObj1, ntObj4,
         emailObj, artifactObj2, fileObj1,
         procObj1, fileObj2, procObj2, procObj3, fileObj3, procObj4,
         fileObj4, dirObj1, artObj3, fileObj5, fileObj6, dirObj2, artObj4, fileObj7, *PEs,
         regkeyObj1, regkeyObj2, valueObj1, valueObj2, userObj1, regkeyObj3,
         artifactObj5, artifactObj6, artifactObj7,
         asnObj1, asnObj2,
         directoryObj3, directoryObj4, directoryObj5,
         domainIpObj1, domainIpObj2,
         softwareObj1, softwareObj2, softwareObj3,
         userObj2, userObj3, userObj4,
         x509Obj1, x509Obj2, x509Obj3,
         asAttr1, asAttr2,
         domainAttr1, domainAttr2, domainAttr3,
         emailAttr1, dnAttr1, emailAttr2, emailAttr3, dnAttr2, emailAttr4,
         ipAttr1, ipAttr2, ipAttr3,
         macAttr1, macAttr2, macAttr3,
         mutexAttr1, mutexAttr2, mutexAttr3,
         urlAttr1, urlAttr2, urlAttr3) = misp_content
        od_id = observed_data.id

        ########################################################################
        #                       NETWORK TRAFFIC OBJECTS.                       #
        ########################################################################
        self._assert_multiple_equal(
            ntObj1.name, ntObj2.name, ntObj3.name, ntObj4.name,
            'network-traffic'
        )
        nt1_id = f'{od_id} - {nt1}'
        self.assertEqual(ntObj1.uuid, uuid5(UUIDv4, nt1_id))
        self._check_wrapped_network_traffic_object(
            ntObj1, nt1_id, ipv4_4, ipv4_5, 8, (ntObj2.uuid, 'encapsulates')
        )
        nt2_id = f'{od_id} - {nt2}'
        self.assertEqual(ntObj2.uuid, uuid5(UUIDv4, nt2_id))
        self._check_wrapped_network_traffic_object(
            ntObj2, nt2_id, ipv4_4, ipv4_6, 9, (ntObj1.uuid, 'encapsulated-by')
        )
        nt3_id = f'{od_id} - {nt3}'
        self.assertEqual(ntObj3.uuid, uuid5(UUIDv4, nt3_id))
        self._check_wrapped_network_traffic_object(
            ntObj3, nt3_id, ipv4_7, ipv4_8, 9,
            (artifactObj1.uuid, 'source-sent'), (ntObj4.uuid, 'encapsulates'),
        )
        nt4_id = f'{od_id} - {nt4}'
        self.assertEqual(ntObj4.uuid, uuid5(UUIDv4, nt4_id))
        self._check_wrapped_network_traffic_object(
            ntObj4, nt4_id, ipv4_8, ipv4_9, 10,
            (artifactObj1.uuid, 'destination-sent'),
            (ntObj3.uuid, 'encapsulated-by'),
        )
        artifact1_id = f'{od_id} - {artifact7}'
        self.assertEqual(artifactObj1.name, 'artifact')
        self.assertEqual(artifactObj1.uuid, uuid5(UUIDv4, artifact1_id))
        self._check_wrapped_attributes(artifact1_id, *artifactObj1.attributes)

        ########################################################################
        #                         EMAIL MESSAGE OBJECT                         #
        ########################################################################
        email_id = f'{od_id} - {email_message}'
        self.assertEqual(emailObj.name, 'email')
        self.assertEqual(emailObj.uuid, uuid5(UUIDv4, email_id))
        received_header_ip, from_dn = self._check_wrapped_email_object(
            emailObj, email_id, email_addr5, email_addr6,
            email_addr7, artifactObj2.uuid, fileObj1.uuid
        )
        self._check_wrapped_attribute(received_header_ip, email_id)
        self._check_wrapped_attribute(from_dn, f'{email_id} - {email_addr5}')
        self.assertEqual(artifactObj2.name, 'artifact')
        artifact2_id = f'{od_id} - {artifact4}'
        self.assertEqual(artifactObj2.uuid, uuid5(UUIDv4, artifact2_id))
        self.assertEqual(len(artifactObj2.attributes), 3)
        payload_bin, *artifactObj2_attributes = artifactObj2.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{artifact2_id} - payload_bin - {payload_data}')
        )
        self._check_wrapped_attributes(artifact2_id, *artifactObj2_attributes)
        self.assertEqual(fileObj1.name, 'file')
        file1_id = f'{od_id} - {file1}'
        self.assertEqual(fileObj1.uuid, uuid5(UUIDv4, file1_id))
        self._check_wrapped_attributes(file1_id, *fileObj1.attributes)

        ########################################################################
        #                           PROCESS OBJECTS                            #
        ########################################################################
        self._assert_multiple_equal(
            procObj1.name, procObj2.name, procObj3.name,
            procObj4.name, 'process'
        )
        self._assert_multiple_equal(fileObj2.name, fileObj3.name, 'file')
        process1_id = f'{od_id} - {process1}'
        self.assertEqual(procObj1.uuid, uuid5(UUIDv4, process1_id))
        self.assertEqual(len(procObj1.attributes), 3)
        self._check_wrapped_attributes(process1_id, *procObj1.attributes)
        self.assertEqual(len(procObj1.references), 3)
        file_ref, parent_ref, child_ref = procObj1.references
        file_ref.relationship_type = 'executes'
        parent_ref.relationship_type = 'child-of'
        child_ref.relationship_type = 'parent-of'
        process2_id = f'{od_id} - {process2}'
        self._assert_multiple_equal(
            parent_ref.referenced_uuid, procObj2.uuid,
            uuid5(UUIDv4, process2_id)
        )
        self.assertEqual(len(procObj2.attributes), 6)
        self._check_wrapped_attributes(process2_id, *procObj2.attributes)
        self.assertEqual(len(procObj2.references), 1)
        binary_ref = procObj2.references[0]
        binary_ref.relationship_type = 'executes'
        file2_id = f'{od_id} - {file7}'
        self._assert_multiple_equal(
            file_ref.referenced_uuid, fileObj2.uuid, uuid5(UUIDv4, file2_id)
        )
        self.assertEqual(len(fileObj2.attributes), 4)
        self._check_wrapped_attributes(file2_id, *fileObj2.attributes)
        process3_id = f'{od_id} - {process3}'
        self._assert_multiple_equal(
            child_ref.referenced_uuid, procObj3.uuid,
            uuid5(UUIDv4, process3_id)
        )
        self.assertEqual(len(procObj3.attributes), 2)
        self._check_wrapped_attributes(process3_id, *procObj3.attributes)
        file3_id = f'{od_id} - {file6}'
        self._assert_multiple_equal(
            binary_ref.referenced_uuid, fileObj3.uuid, uuid5(UUIDv4, file3_id)
        )
        self.assertEqual(len(fileObj3.attributes), 4)
        self._check_wrapped_attributes(file3_id, *fileObj3.attributes)
        process4_id = f'{od_id} - {process4}'
        self.assertEqual(procObj4.uuid, uuid5(UUIDv4, process4_id))
        self.assertEqual(len(procObj4.attributes), 3)
        self._check_wrapped_attributes(process4_id, *procObj4.attributes)

        ########################################################################
        #                           FILE OBJECTS                               #
        ########################################################################
        self._assert_multiple_equal(
            fileObj4.name, fileObj5.name, fileObj6.name, fileObj7.name, 'file'
        )
        self._assert_multiple_equal(dirObj1.name, dirObj2.name, 'directory')
        self._assert_multiple_equal(artObj3.name, artObj4.name, 'artifact')
        file4_id = f'{od_id} - {file2}'
        self.assertEqual(len(fileObj4.attributes), 6)
        self._check_wrapped_attributes(file4_id, *fileObj4.attributes)
        self.assertEqual(len(fileObj4.references), 1)
        parent_ref = fileObj4.references[0]
        self.assertEqual(parent_ref.relationship_type, 'contained-in')
        directory1_id = f'{od_id} - {directory4}'
        self._assert_multiple_equal(
            parent_ref.referenced_uuid, dirObj1.uuid,
            uuid5(UUIDv4, directory1_id)
        )
        self.assertEqual(len(dirObj1.attributes), 1)
        self._check_wrapped_attributes(directory1_id, *dirObj1.attributes)
        artifact3_id = f'{od_id} - {artifact5}'
        self.assertEqual(artObj3.uuid, uuid5(UUIDv4, artifact3_id))
        self.assertEqual(len(artObj3.attributes), 5)
        payload_bin, *artObj3_attributes = artObj3.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{artifact3_id} - payload_bin - {payload_data}')
        )
        self._check_wrapped_attributes(artifact3_id, *artObj3_attributes)
        self.assertEqual(len(artObj3.references), 1)
        content_ref = artObj3.references[0]
        self.assertEqual(content_ref.relationship_type, 'content-of')
        self._assert_multiple_equal(
            content_ref.referenced_uuid, fileObj4.uuid, uuid5(UUIDv4, file4_id)
        )
        file5_id = f'{od_id} - {file3}'
        self.assertEqual(fileObj5.uuid, uuid5(UUIDv4, file5_id))
        self.assertEqual(len(fileObj5.attributes), 3)
        self._check_wrapped_attributes(file5_id, *fileObj5.attributes)
        self.assertEqual(len(fileObj5.references), 2)
        contains_file_ref, contains_directory_ref = fileObj5.references
        self._assert_multiple_equal(
            contains_file_ref.relationship_type,
            contains_directory_ref.relationship_type,
            'contains'
        )
        file6_id = f'{od_id} - {file4}'
        self.assertEqual(len(fileObj6.attributes), 6)
        self._check_wrapped_attributes(file6_id, *fileObj6.attributes)
        self.assertEqual(len(fileObj6.references), 1)
        parent_ref = fileObj6.references[0]
        self.assertEqual(parent_ref.relationship_type, 'contained-in')
        directory2_id = f'{od_id} - {directory5}'
        self._assert_multiple_equal(
            contains_directory_ref.referenced_uuid, parent_ref.referenced_uuid,
            dirObj2.uuid, uuid5(UUIDv4, directory2_id)
        )
        self.assertEqual(len(dirObj2.attributes), 1)
        self._check_wrapped_attributes(directory2_id, *dirObj2.attributes)
        artifact4_id = f'{od_id} - {artifact6}'
        self.assertEqual(artObj4.uuid, uuid5(UUIDv4, artifact4_id))
        self.assertEqual(len(artObj4.attributes), 5)
        payload_bin, *artObj4_attributes = artObj4.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{artifact4_id} - payload_bin - {payload_data}')
        )
        self._check_wrapped_attributes(artifact4_id, *artObj4_attributes)
        self.assertEqual(len(artObj4.references), 1)
        content_ref = artObj4.references[0]
        self.assertEqual(content_ref.relationship_type, 'content-of')
        self._assert_multiple_equal(
            contains_file_ref.referenced_uuid, content_ref.referenced_uuid,
            fileObj6.uuid, uuid5(UUIDv4, file6_id)
        )
        file7_id = f'{od_id} - {file5}'
        self.assertEqual(fileObj7.uuid, uuid5(UUIDv4, file7_id))
        self.assertEqual(len(fileObj7.attributes), 7)
        self._check_wrapped_attributes(file7_id, *fileObj7.attributes)
        self.assertEqual(len(fileObj7.references), 1)
        pe_reference = fileObj7.references[0]
        self.assertEqual(pe_reference.relationship_type, 'includes')
        peObj, *sections = PEs
        pe_id = f'{file7_id} - windows-pebinary-ext'
        self.assertEqual(peObj.name, 'pe')
        self._assert_multiple_equal(
            pe_reference.referenced_uuid, peObj.uuid, uuid5(UUIDv4, pe_id)
        )
        self.assertEqual(len(peObj.attributes), 3)
        self._check_wrapped_attributes(pe_id, *peObj.attributes)
        self.assertEqual(len(peObj.references), len(sections))
        for section_ref, section in zip(peObj.references, enumerate(sections)):
            index, section_object = section
            object_id = f'{pe_id} - sections - {index}'
            self.assertEqual(section_ref.relationship_type, 'includes')
            self._assert_multiple_equal(
                section_ref.referenced_uuid, section_object.uuid,
                uuid5(UUIDv4, object_id)
            )
            self.assertEqual(section_object.name, 'pe-section')
            self.assertEqual(len(section_object.attributes), 4)
            self._check_wrapped_attributes(
                object_id, *section_object.attributes
            )

        ########################################################################
        #                         REGISTRY KEY OBJECTS                         #
        ########################################################################
        self._assert_multiple_equal(
            regkeyObj1.name, regkeyObj2.name, regkeyObj3.name, 'registry-key'
        )
        self._assert_multiple_equal(
            valueObj1.name, valueObj2.name, 'registry-key-value'
        )
        regkey1_id = f'{od_id} - {regkey1}'
        self.assertEqual(regkeyObj1.uuid, uuid5(UUIDv4, regkey1_id))
        self.assertEqual(len(regkeyObj1.attributes), 5)
        self._check_wrapped_attributes(regkey1_id, *regkeyObj1.attributes)
        regkey2_id = f'{od_id} - {regkey2}'
        self.assertEqual(len(regkeyObj2.attributes), 2)
        self._check_wrapped_attributes(regkey2_id, *regkeyObj2.attributes)
        self.assertEqual(len(regkeyObj2.references), 2)
        for value_ref, value in zip(regkeyObj2.references, enumerate((valueObj1, valueObj2))):
            self.assertEqual(value_ref.relationship_type, 'contains')
            index, value_object = value
            value_id = f'{regkey2_id} - values - {index}'
            self._assert_multiple_equal(
                value_ref.referenced_uuid, value_object.uuid,
                uuid5(UUIDv4, value_id)
            )
            self.assertEqual(len(value_object.attributes), 3)
            self._check_wrapped_attributes(value_id, *value_object.attributes)
        self.assertEqual(userObj1.name, 'user-account')
        user1_id = f'{od_id} - {user1}'
        self.assertEqual(userObj1.uuid, uuid5(UUIDv4, user1_id))
        self.assertEqual(len(userObj1.attributes), 4)
        self._check_wrapped_attributes(user1_id, *userObj1.attributes)
        self.assertEqual(len(userObj1.references), 1)
        creates_ref = userObj1.references[0]
        self.assertEqual(creates_ref.relationship_type, 'creates')
        self._assert_multiple_equal(
            creates_ref.referenced_uuid, regkeyObj2.uuid,
            uuid5(UUIDv4, regkey2_id)
        )
        regkey3_id = f'{od_id} - {regkey3}'
        self.assertEqual(regkeyObj3.uuid, uuid5(UUIDv4, regkey3_id))
        self.assertEqual(len(regkeyObj3.attributes), 5)
        self._check_wrapped_attributes(regkey3_id, *regkeyObj3.attributes)

        ########################################################################
        #                           ARTIFACT OBJECTS                           #
        ########################################################################
        self._assert_multiple_equal(
            artifactObj5.name, artifactObj6.name, artifactObj7.name, 'artifact'
        )
        artifact5_id = f'{od_id} - {artifact1}'
        self.assertEqual(artifactObj5.uuid, uuid5(UUIDv4, artifact5_id))
        self.assertEqual(len(artifactObj5.attributes), 6)
        payload_bin, md5, *artifactObj5_attributes = artifactObj5.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{artifact5_id} - payload_bin - {payload_data}')
        )
        self._check_wrapped_attribute(md5, artifact5_id)
        self._check_wrapped_attributes(artifact5_id, *artifactObj5_attributes)
        artifact6_id = f'{od_id} - {artifact2}'
        self.assertEqual(artifactObj6.uuid, uuid5(UUIDv4, artifact6_id))
        self._check_wrapped_attributes(artifact6_id, *artifactObj6.attributes)
        artifact7_id = f'{od_id} - {artifact3}'
        self.assertEqual(artifactObj7.uuid, uuid5(UUIDv4, artifact7_id))
        self.assertEqual(len(artifactObj7.attributes), 6)
        payload_bin, *artifactObj7_attributes = artifactObj7.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{artifact7_id} - payload_bin - {payload_data}')
        )
        self._check_wrapped_attributes(artifact7_id, *artifactObj7_attributes)

        ########################################################################
        #                      AUTONOMOUS SYSTEM OBJECTS.                      #
        ########################################################################
        self._assert_multiple_equal(asnObj1.name, asnObj2.name, 'asn')
        as1_id = f'{od_id} - {AS1}'
        self.assertEqual(asnObj1.uuid, uuid5(UUIDv4, as1_id))
        self._check_wrapped_attributes(as1_id, *asnObj1.attributes)
        as2_id = f'{od_id} - {AS3}'
        self.assertEqual(asnObj2.uuid, uuid5(UUIDv4, as2_id))
        self._check_wrapped_attributes(as2_id, *asnObj2.attributes)

        ########################################################################
        #                        DIRECTORY OBJECTS.                            #
        ########################################################################
        self._assert_multiple_equal(
            directoryObj3.name, directoryObj4.name,
            directoryObj5.name, 'directory'
        )
        directory3_id = f'{od_id} - {directory1}'
        self.assertEqual(directoryObj3.uuid, uuid5(UUIDv4, directory3_id))
        self.assertEqual(len(directoryObj3.attributes), 5)
        self._check_wrapped_attributes(directory3_id, *directoryObj3.attributes)
        directory4_id = f'{od_id} - {directory2}'
        self.assertEqual(directoryObj4.uuid, uuid5(UUIDv4, directory4_id))
        self.assertEqual(len(directoryObj4.attributes), 5)
        self._check_wrapped_attributes(directory4_id, *directoryObj4.attributes)
        directory5_id = f'{od_id} - {directory3}'
        self.assertEqual(directoryObj5.uuid, uuid5(UUIDv4, directory5_id))
        self.assertEqual(len(directoryObj5.attributes), 5)
        self._check_wrapped_attributes(directory5_id, *directoryObj5.attributes)

        ########################################################################
        #                           DOMAIN-IP OBJECT                           #
        ########################################################################
        self._assert_multiple_equal(
            domainIpObj1.name, domainIpObj2.name, 'domain-ip'
        )
        domainIp1_id = f'{od_id} - {domain4}'
        self._check_domain_ip_fields(
            domainIpObj1, observed_data.objects[domain4],
            observed_data.objects[ipv4_1], observed_data.objects[ipv6_1],
            domainIp1_id, f'{domainIp1_id} - {ipv4_1}',
            f'{domainIp1_id} - {ipv6_1}'
        )
        domainIp2_id = f'{od_id} - {domain5}'
        self.assertEqual(domainIpObj2.uuid, uuid5(UUIDv4, domainIp2_id))
        self.assertEqual(len(domainIpObj2.attributes), 1)
        domainAttribute2 = domainIpObj2.attributes[0]
        self.assertEqual(
            domainAttribute2.uuid,
            uuid5(UUIDv4, f'{domainIp2_id} - domain - {domainAttribute2.value}')
        )
        self.assertEqual(len(domainIpObj2.references), 1)
        alias_ref = domainIpObj2.references[0]
        self.assertEqual(alias_ref.relationship_type, 'alias-of')
        self._assert_multiple_equal(
            alias_ref.referenced_uuid, domainIpObj1.uuid
        )

        ########################################################################
        #                           SOFTWARE OBJECTS                           #
        ########################################################################
        self._assert_multiple_equal(
            softwareObj1.name, softwareObj2.name, softwareObj3.name, 'software'
        )
        software1_id = f'{od_id} - {software1}'
        self.assertEqual(softwareObj1.uuid, uuid5(UUIDv4, software1_id))
        self.assertEqual(len(softwareObj1.attributes), 4)
        self._check_wrapped_attributes(software1_id, *softwareObj1.attributes)
        software2_id = f'{od_id} - {software2}'
        self.assertEqual(softwareObj2.uuid, uuid5(UUIDv4, software2_id))
        self.assertEqual(len(softwareObj2.attributes), 4)
        self._check_wrapped_attributes(software2_id, *softwareObj2.attributes)
        software3_id = f'{od_id} - {software3}'
        self.assertEqual(softwareObj3.uuid, uuid5(UUIDv4, software3_id))
        self.assertEqual(len(softwareObj3.attributes), 8)
        self._check_wrapped_attributes(software3_id, *softwareObj3.attributes)

        ########################################################################
        #                         USER-ACCOUNT OBJECTS                         #
        ########################################################################
        self._assert_multiple_equal(
            userObj2.name, userObj3.name, userObj4.name, 'user-account'
        )
        user_account2_id = f'{od_id} - {user_account2}'
        self.assertEqual(userObj2.uuid, uuid5(UUIDv4, user_account2_id))
        self.assertEqual(len(userObj2.attributes), 11)
        self._check_wrapped_attributes(user_account2_id, *userObj2.attributes)
        user_account3_id = f'{od_id} - {user_account3}'
        self.assertEqual(userObj3.uuid, uuid5(UUIDv4, user_account3_id))
        self.assertEqual(len(userObj3.attributes), 4)
        self._check_wrapped_attributes(user_account3_id, *userObj3.attributes)
        user_account4_id = f'{od_id} - {user_account4}'
        self.assertEqual(userObj4.uuid, uuid5(UUIDv4, user_account4_id))
        self.assertEqual(len(userObj4.attributes), 11)
        self._check_wrapped_attributes(user_account4_id, *userObj4.attributes)

        ########################################################################
        #                             X509 OBJECTS                             #
        ########################################################################
        self._assert_multiple_equal(
            x509Obj1.name, x509Obj2.name, x509Obj3.name, 'x509'
        )
        x509_1_id = f'{od_id} - {x509_cert1}'
        self.assertEqual(x509Obj1.uuid, uuid5(UUIDv4, x509_1_id))
        self.assertEqual(len(x509Obj1.attributes), 14)
        self._check_wrapped_attributes(x509_1_id, *x509Obj1.attributes)
        x509_2_id = f'{od_id} - {x509_cert2}'
        self.assertEqual(x509Obj2.uuid, uuid5(UUIDv4, x509_2_id))
        self.assertEqual(len(x509Obj2.attributes), 14)
        self._check_wrapped_attributes(x509_2_id, *x509Obj2.attributes)
        x509_3_id = f'{od_id} - {x509_cert3}'
        self.assertEqual(x509Obj3.uuid, uuid5(UUIDv4, x509_3_id))
        self.assertEqual(len(x509Obj3.attributes), 14)
        self._check_wrapped_attributes(x509_3_id, *x509Obj3.attributes)

        ########################################################################
        #                     AUTONOMOUS SYSTEM ATTRIBUTES                     #
        ########################################################################
        self._assert_multiple_equal(asAttr1.type, asAttr2.type, 'AS')
        self.assertEqual(asAttr1.uuid, uuid5(UUIDv4, f'{od_id} - {AS2}'))
        self.assertEqual(asAttr2.uuid, uuid5(UUIDv4, f'{od_id} - {AS4}'))

        ########################################################################
        #                          DOMAIN ATTRIBUTES.                          #
        ########################################################################
        self._assert_multiple_equal(
            domainAttr1.type, domainAttr2.type, domainAttr3.type, 'domain'
        )
        self.assertEqual(
            domainAttr1.uuid, uuid5(UUIDv4, f'{od_id} - {domain1}')
        )
        self.assertEqual(
            domainAttr2.uuid, uuid5(UUIDv4, f'{od_id} - {domain2}')
        )
        self.assertEqual(
            domainAttr3.uuid, uuid5(UUIDv4, f'{od_id} - {domain3}')
        )

        ########################################################################
        #                           EMAIL ATTRIBUTES                           #
        ########################################################################
        self._assert_multiple_equal(
            emailAttr1.type, emailAttr2.type, emailAttr3.type,
            emailAttr4.type, 'email'
        )
        self._assert_multiple_equal(
            dnAttr1.type, dnAttr2.type, 'email-dst-display-name'
        )
        email1_id = f'{od_id} - {email_addr1}'
        self.assertEqual(
            emailAttr1.uuid,
            uuid5(UUIDv4, f'{email1_id} - email - {emailAttr1.value}')
        )
        self.assertEqual(
            dnAttr1.uuid,
            uuid5(
                UUIDv4,
                f'{email1_id} - email-dst-display-name - {dnAttr1.value}'
            )
        )
        self.assertEqual(
            emailAttr2.uuid, uuid5(UUIDv4, f'{od_id} - {email_addr2}')
        )
        email3_id = f'{od_id} - {email_addr3}'
        self.assertEqual(
            emailAttr3.uuid,
            uuid5(UUIDv4, f'{email3_id} - email - {emailAttr3.value}')
        )
        self.assertEqual(
            dnAttr2.uuid,
            uuid5(
                UUIDv4,
                f'{email3_id} - email-dst-display-name - {dnAttr2.value}'
            )
        )
        self.assertEqual(
            emailAttr4.uuid, uuid5(UUIDv4, f'{od_id} - {email_addr4}')
        )

        ########################################################################
        #                            IP ATTRIBUTES.                            #
        ########################################################################
        self._assert_multiple_equal(
            ipAttr1.type, ipAttr2.type, ipAttr3.type, 'ip-dst'
        )
        self.assertEqual(ipAttr1.uuid, uuid5(UUIDv4, f'{od_id} - {ipv4_2}'))
        self.assertEqual(ipAttr2.uuid, uuid5(UUIDv4, f'{od_id} - {ipv4_3}'))
        self.assertEqual(ipAttr3.uuid, uuid5(UUIDv4, f'{od_id} - {ipv6_2}'))

        ########################################################################
        #                            MAC ATTRIBUTES                            #
        ########################################################################
        self._assert_multiple_equal(
            macAttr1.type, macAttr2.type, macAttr3.type, 'mac-address'
        )
        self.assertEqual(macAttr1.uuid, uuid5(UUIDv4, f'{od_id} - {mac1}'))
        self.assertEqual(macAttr2.uuid, uuid5(UUIDv4, f'{od_id} - {mac2}'))
        self.assertEqual(macAttr3.uuid, uuid5(UUIDv4, f'{od_id} - {mac3}'))

        ########################################################################
        #                           MUTEX ATTRIBUTES                           #
        ########################################################################
        self._assert_multiple_equal(
            mutexAttr1.type, mutexAttr2.type, mutexAttr3.type, 'mutex'
        )
        self.assertEqual(mutexAttr1.uuid, uuid5(UUIDv4, f'{od_id} - {mutex1}'))
        self.assertEqual(mutexAttr2.uuid, uuid5(UUIDv4, f'{od_id} - {mutex2}'))
        self.assertEqual(mutexAttr3.uuid, uuid5(UUIDv4, f'{od_id} - {mutex3}'))

        ########################################################################
        #                            URL ATTRIBUTES                            #
        ########################################################################
        self._assert_multiple_equal(
            urlAttr1.type, urlAttr2.type, urlAttr3.type, 'url'
        )
        self.assertEqual(urlAttr1.uuid, uuid5(UUIDv4, f'{od_id} - {url1}'))
        self.assertEqual(urlAttr2.uuid, uuid5(UUIDv4, f'{od_id} - {url2}'))
        self.assertEqual(urlAttr3.uuid, uuid5(UUIDv4, f'{od_id} - {url3}'))

    def test_stix20_bundle_with_x509_objects(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_x509_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2 = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects
        self._check_x509_object(multiple1, observed_data1, '0')
        self._check_x509_object(multiple2, observed_data1, '1')
        self._check_x509_object(single, observed_data2)
        self._populate_ext_observed_data_documentation(
            misp_object=single, observed_data=observed_data2
        )

    ############################################################################
    #            OBSERVED DATA WITH INLINE INDICATOR IMPORT TESTS              #
    ############################################################################

    def _check_indicator_ids_attribute(
            self, attribute, observed_data, identifier):
        self.assertTrue(attribute.to_ids)
        self.assertEqual(attribute.uuid, uuid5(UUIDv4, identifier))
        self.assertEqual(attribute.timestamp, observed_data.modified)

    def _check_indicator_ids_object_attribute(
            self, attribute, indicator, observed_data, object_id,
            object_relation):
        self.assertTrue(attribute.to_ids)
        self.assertEqual(
            attribute.uuid,
            uuid5(
                UUIDv4,
                (
                    f'{indicator.id} - {object_id}'
                    f' - {object_relation} - {attribute.value}'
                )
            )
        )

    def test_stix20_bundle_with_artifact_objects_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_artifact_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, indicator = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects
        self._check_artifact_object(multiple1, observed_data1, '0')
        self._check_misp_object_fields(multiple2, observed_data1, '1')
        self._check_artifact_with_url_fields(
            multiple2, observed_data1.objects['1'], f'{observed_data1.id} - 1',
            indicator=indicator
        )
        self._check_artifact_object(single, observed_data2)

    def test_stix20_bundle_with_as_objects_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_as_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, observed_data3, indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 4)
        m_object, s_object, m_attribute, s_attribute = misp_content
        self._check_as_object(m_object, observed_data1, '0', indicator=indicator)
        self._check_as_object(s_object, observed_data2)
        self._check_as_attribute(m_attribute, observed_data1, '1')
        self._check_as_attribute(s_attribute, observed_data3)

    def test_stix20_bundle_with_directory_objects_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_directory_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, indicator = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 3)
        single_directory, directory, referenced_directory = misp_objects
        self._check_directory_object(single_directory, observed_data1)
        self._check_directory_object(
            directory, observed_data2, '0', indicator=indicator
        )
        self._check_directory_object(referenced_directory, observed_data2, '1')
        reference = directory.references[0]
        self._assert_multiple_equal(
            reference.referenced_uuid,
            referenced_directory.uuid,
            uuid5(UUIDv4, f'{observed_data2.id} - 1')
        )
        self.assertEqual(reference.relationship_type, 'contains')

    def test_stix20_bundle_with_domain_attributes_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_attributes_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(bundle)
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, indicator = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 3)
        m_domain1, m_domain2, s_domain = attributes
        self._check_indicator_ids_attribute(
            m_domain1, observed_data1,
            f'{indicator.id} - {observed_data1.id} - 0'
        )
        self.assertEqual(m_domain1.type, 'domain')
        self.assertEqual(m_domain1.value, observed_data1.objects['0'].value)
        self._check_generic_attribute(observed_data1, m_domain2, 'domain', '1')
        self._check_generic_attribute(observed_data2, s_domain, 'domain')

    def test_stix20_bundle_with_domain_ip_objects_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_ip_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        domain_ip_object, domain_object = misp_objects
        self._assert_multiple_equal(
            domain_ip_object.name, domain_object.name, 'domain-ip')
        self._check_misp_object_fields(domain_ip_object, observed_data, '0')
        self._check_domain_ip_fields(
            domain_ip_object, observed_data.objects['0'],
            observed_data.objects['1'], observed_data.objects['2'],
            f'{observed_data.id} - 0', f'{observed_data.id} - 0 - 1',
            f'{observed_data.id} - 0 - 2', indicator=indicator
        )
        self._check_misp_object_fields(domain_object, observed_data, '3')
        object_id = f'{observed_data.id} - 3'
        self.assertEqual(len(domain_object.attributes), 1)
        domain = observed_data.objects['3']
        domain_attribute = domain_object.attributes[0]
        self._assert_multiple_equal(
            domain_attribute.type, domain_attribute.object_relation, 'domain'
        )
        self.assertEqual(domain_attribute.value, domain.value)
        self.assertEqual(
            domain_attribute.uuid,
            uuid5(UUIDv4, f'{object_id} - domain - {domain.value}')
        )
        self.assertEqual(len(domain_object.references), 1)
        resolving_reference = domain_object.references[0]
        self.assertEqual(
            resolving_reference.referenced_uuid, domain_ip_object.uuid
        )
        self.assertEqual(resolving_reference.relationship_type, 'alias-of')

    def test_stix20_bundle_with_email_address_objects_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_email_address_attributes_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, observed_data3, indicator = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 6)
        mm_address, mm_display_name, ms_address, sm_address, sm_display_name, ss_address = attributes
        identifier = f"{indicator.id} - {observed_data1.id} - 0"
        self._check_indicator_ids_attribute(
            mm_address, observed_data1,
            f'{identifier} - email - {mm_address.value}'
        )
        self.assertEqual(mm_address.type, 'email')
        self.assertEqual(
            mm_address.value, observed_data1.objects['0'].value
        )
        self._check_indicator_ids_attribute(
            mm_display_name, observed_data1,
            f'{identifier} - email-dst-display-name - {mm_display_name.value}'
        )
        self.assertEqual(mm_display_name.type, 'email-dst-display-name')
        self.assertEqual(
            mm_display_name.value,
            observed_data1.objects['0'].display_name
        )
        self._check_email_address_attribute(observed_data1, ms_address, '1')
        self._check_email_address_attribute_with_display_name(
            observed_data2, sm_address, sm_display_name
        )
        self._check_email_address_attribute(observed_data3, ss_address)

    def test_stix20_bundle_with_email_message_objects_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_email_message_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 3)
        email_object, artifact_object, file_object = misp_objects
        self.assertEqual(email_object.name, 'email')
        self._check_email_object(
            email_object, observed_data, '0', '1', '2', '3', indicator=indicator
        )
        email_references = email_object.references
        self.assertEqual(len(email_references), 2)
        artifact_reference, file_reference = email_references
        self.assertEqual(
            artifact_reference.referenced_uuid, artifact_object.uuid
        )
        self.assertEqual(artifact_reference.relationship_type, 'contains')
        self.assertEqual(file_reference.referenced_uuid, file_object.uuid)
        self.assertEqual(file_reference.relationship_type, 'contains')
        self._check_email_artifact_object(artifact_object, observed_data, '4')
        self._check_email_file_object(file_object, observed_data, '5')

    def test_stix20_bundle_with_file_objects_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_file_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, observed_data3, indicator = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 13)
        file1, directory1, artifact1, zip_file, file2, directory2, artifact2, file3, pe, *sections = misp_objects
        self._check_file_object(
            file1, observed_data1, '0', indicator=indicator
        )
        self._check_file_directory_object(directory1, observed_data1, '1')
        self._check_content_ref_object(artifact1, observed_data1, '2')
        self._check_file_object_references(file1, directory1, artifact1)
        self._check_archive_file_object(zip_file, observed_data2)
        self._check_archive_object_references(zip_file, file2, directory2)
        self._check_file_object(
            file2, observed_data2, '1', indicator=indicator
        )
        self._check_file_directory_object(directory2, observed_data2, '2')
        self._check_content_ref_object(artifact2, observed_data2, '3')
        self.assertEqual(len(file2.references), 1)
        file_reference = file2.references[0]
        self.assertEqual(file_reference.referenced_uuid, directory2.uuid)
        self.assertEqual(file_reference.relationship_type, 'contained-in')
        self.assertEqual(len(artifact2.references), 1)
        artifact_reference = artifact2.references[0]
        self.assertEqual(artifact_reference.referenced_uuid, file2.uuid)
        self.assertEqual(artifact_reference.relationship_type, 'content-of')
        self._check_file_and_pe_objects(observed_data3, file3, pe, *sections)

    def test_stix20_bundle_with_ip_address_attributes_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_ip_address_attributes_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(bundle)
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, indicator = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 3)
        m_ip1, m_ip2, s_ip = attributes
        self._check_indicator_ids_attribute(
            m_ip1, observed_data1, f'{indicator.id} - {observed_data1.id} - 0'
        )
        self.assertEqual(m_ip1.type, 'ip-dst')
        self.assertEqual(m_ip1.value, observed_data1.objects['0'].value)
        self._check_generic_attribute(observed_data1, m_ip2, 'ip-dst', '1')
        self._check_generic_attribute(observed_data2, s_ip, 'ip-dst')

    def test_stix20_bundle_with_mac_address_attributes_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_mac_address_attributes_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(bundle)
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, indicator = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 3)
        m_mac1, m_mac2, s_mac = attributes
        self._check_indicator_ids_attribute(
            m_mac1, observed_data1, f'{indicator.id} - {observed_data1.id} - 0'
        )
        self.assertEqual(m_mac1.type, 'mac-address')
        self.assertEqual(m_mac1.value, observed_data1.objects['0'].value)
        self._check_generic_attribute(
            observed_data1, m_mac2, 'mac-address', '1'
        )
        self._check_generic_attribute(observed_data2, s_mac, 'mac-address')

    def test_stix20_bundle_with_mutex_attributes_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_mutex_attributes_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(bundle)
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, indicator = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 3)
        m_mutex1, m_mutex2, s_mutex = attributes
        self._check_indicator_ids_attribute(
            m_mutex1, observed_data1, f'{indicator.id} - {observed_data1.id} - 0'
        )
        self.assertEqual(m_mutex1.type, 'mutex')
        self.assertEqual(m_mutex1.value, observed_data1.objects['0'].name)
        self._check_generic_attribute(
            observed_data1, m_mutex2, 'mutex', '1', 'name'
        )
        self._check_generic_attribute(
            observed_data2, s_mutex, 'mutex', feature='name'
        )

    def test_stix20_bundle_with_network_traffic_objects_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_network_traffic_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, indicator = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 5)
        nt1, nt2, nt3, artifact, nt4 = misp_objects
        self._check_network_traffic_object_with_packet_sizes(
            nt1, observed_data1, '3', '0', '1', 8
        )
        self.assertEqual(len(nt1.references), 1)
        encapsulates1 = nt1.references[0]
        self.assertEqual(encapsulates1.referenced_uuid, nt2.uuid)
        self._check_misp_object_fields(nt2, observed_data1, '4')
        self.assertEqual(nt2.name, 'network-traffic')
        self._check_network_traffic_object_with_packet_counts(
            nt2, observed_data1, '4', '0', '2', 9, indicator=indicator
        )
        self.assertEqual(len(nt2.references), 1)
        encapsulated1 = nt2.references[0]
        self.assertEqual(encapsulated1.referenced_uuid, nt1.uuid)
        self._check_network_traffic_object_with_packet_sizes(
            nt3, observed_data2, '3', '0', '1', 9
        )
        self.assertEqual(len(nt3.references), 2)
        payload_ref, encapsulates2 = nt3.references
        self.assertEqual(encapsulates2.referenced_uuid, nt4.uuid)
        self.assertEqual(payload_ref.referenced_uuid, artifact.uuid)
        self.assertEqual(payload_ref.relationship_type, 'source-sent')
        self._check_misp_object_fields(artifact, observed_data2, '5')
        self._check_payload_object_fields(
            artifact, observed_data2.objects['5'],
            f'{observed_data2.id} - 5'
        )
        self._check_misp_object_fields(nt4, observed_data2, '4')
        self.assertEqual(nt4.name, 'network-traffic')
        self._check_network_traffic_object_with_packet_counts(
            nt4, observed_data2, '4', '1', '2', 10, indicator=indicator
        )
        self.assertEqual(len(nt4.references), 2)
        payload_ref, encapsulated2 = nt4.references
        self.assertEqual(encapsulated2.referenced_uuid, nt3.uuid)
        self._assert_multiple_equal(
            encapsulates1.relationship_type, encapsulates2.relationship_type,
            'encapsulates'
        )
        self._assert_multiple_equal(
            encapsulated1.relationship_type, encapsulated2.relationship_type,
            'encapsulated-by'
        )

    def test_stix20_bundle_with_process_objects_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_process_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, indicator = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 6)
        multiple, image1, parent, child, image2, single = misp_objects
        self._assert_multiple_equal(
            multiple.name, parent.name, child.name, single.name, 'process'
        )
        self._assert_multiple_equal(image1.name, image2.name, 'file')
        self._check_misp_object_fields(multiple, observed_data1, '0')
        self._check_process_multiple_fields(
            multiple, observed_data1.objects['0'],
            f'{observed_data1.id} - 0', indicator=indicator
        )
        self._check_misp_object_fields(image1, observed_data1, '4')
        self._check_process_image_reference_fields(
            image1, observed_data1.objects['4'], f'{observed_data1.id} - 4'
        )
        self._check_misp_object_fields(parent, observed_data1, '1')
        self._check_process_parent_fields(
            parent, observed_data1.objects['1'], f'{observed_data1.id} - 1'
        )
        self._check_misp_object_fields(child, observed_data1, '3')
        self._check_process_child_fields(
            child, observed_data1.objects['3'], f'{observed_data1.id} - 3'
        )
        self._check_misp_object_fields(image2, observed_data1, '2')
        self._check_process_image_reference_fields(
            image2, observed_data1.objects['2'], f'{observed_data1.id} - 2'
        )
        self._check_misp_object_fields(single, observed_data2)
        self._check_process_single_fields(
            single, observed_data2.objects['0'], observed_data2.id
        )
        self._check_process_object_references(
            multiple, parent, child, image1, image2
        )

    def test_stix20_bundle_with_registry_key_objects_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_registry_key_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, indicator = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 6)
        multiple1, multiple2, value1, value2, creator_user, single = misp_objects
        self._check_registry_key_object(
            multiple1, observed_data1, identifier='0'
        )
        self._check_registry_key_object(
            multiple2, observed_data1, value1, value2,
            identifier='1', indicator=indicator
        )
        self._check_registry_key_object(single, observed_data2)
        self._check_misp_object_fields(creator_user, observed_data1, '2')
        self._check_creator_user_fields(
            creator_user, observed_data1.objects['2'],
            f'{observed_data1.id} - 2'
        )
        self.assertEqual(len(creator_user.references), 1)
        reference = creator_user.references[0]
        self.assertEqual(reference.referenced_uuid, multiple2.uuid)
        self.assertEqual(reference.relationship_type, 'creates')

    def test_stix20_bundle_with_software_objects_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_software_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, indicator = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects
        self._check_software_object(multiple1, observed_data1, '0', indicator=indicator)
        self._check_misp_object_fields(multiple2, observed_data1, '1')
        self.assertEqual(multiple2.name, 'software')
        self._check_attributes_fields(
            'software', f'{observed_data1.id} - 1', *multiple2.attributes,
            indicator=indicator
        )
        self._check_misp_object_fields(single, observed_data2)
        self._check_software_with_swid_fields(
            single, observed_data2.objects['0'], observed_data2.id
        )

    def test_stix20_bundle_with_url_attributes_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_url_attributes_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(bundle)
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, indicator = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 3)
        m_url1, m_url2, s_url = attributes
        self._check_indicator_ids_attribute(
            m_url1, observed_data1, f'{indicator.id} - {observed_data1.id} - 0'
        )
        self.assertEqual(m_url1.type, 'url')
        self.assertEqual(m_url1.value, observed_data1.objects['0'].value)
        self._check_generic_attribute(observed_data1, m_url2, 'url', '1')
        self._check_generic_attribute(observed_data2, s_url, 'url')

    def test_stix20_bundle_with_user_account_objects_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_user_account_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, indicator = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects
        self._assert_multiple_equal(
            multiple1.name, multiple2.name, single.name, 'user-account'
        )
        self._check_misp_object_fields(multiple1, observed_data1, '0')
        self.assertEqual(len(multiple1.attributes), 11)
        user_account = observed_data1.objects['0']
        object_id = f'{observed_data1.id} - 0'
        self._check_user_account_fields(
            multiple1.attributes[:7], user_account, object_id, indicator=indicator
        )
        self._check_user_account_timeline_fields(
            multiple1.attributes[7:-1], user_account, object_id
        )
        password_last_changed = multiple1.attributes[-1]
        self.assertEqual(
            password_last_changed.object_relation, 'password_last_changed'
        )
        self.assertEqual(
            password_last_changed.value, user_account.password_last_changed
        )
        self.assertEqual(
            password_last_changed.uuid,
            uuid5(
                UUIDv4,
                f'{object_id} - password_last_changed'
                f' - {password_last_changed.value}'
            )
        )
        self._check_misp_object_fields(multiple2, observed_data1, '1')
        self.assertEqual(multiple2.name, 'user-account')
        self._check_attributes_fields(
            'user-account', f'{observed_data1.id} - 1', *multiple2.attributes,
            indicator=indicator
        )
        self._check_misp_object_fields(single, observed_data2)
        self.assertEqual(len(single.attributes), 11)
        user_account = observed_data2.objects['0']
        self._check_user_account_fields(
            single.attributes[:7], user_account, observed_data2.id
        )
        self._check_user_account_extension_fields(
            single.attributes[7:], user_account.extensions['unix-account-ext'],
            observed_data2.id
        )

    def test_stix20_bundle_with_wrapped_observable_objects_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_wrapped_observable_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, *indicators = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        (artifact1, artifact2, artifact3,
         AS1, AS2, AS3, AS4,
         directory1, directory2, directory3,
         domain1, domain2, domain3,
         domain4, ipv4_1, ipv6_1, domain5,
         email_addr1, email_addr2, email_addr3, email_addr4,
         email_message, email_addr5, email_addr6, email_addr7, artifact4, file1,
         file2, directory4, artifact5, file3, file4, directory5, artifact6, file5,
         ipv4_2, ipv6_2, ipv4_3,
         mac1, mac2, mac3,
         mutex1, mutex2, mutex3,
         ipv4_4, ipv4_5, ipv4_6, nt1, nt2, ipv4_7, ipv4_8, ipv4_9, nt3, nt4, artifact7,
         process1, process2, file6, process3, file7, process4,
         regkey1, regkey2, user1, regkey3,
         software1, software2, software3,
         url1, url2, url3,
         user_account2, user_account3, user_account4,
         x509_cert1, x509_cert2, x509_cert3) = observed_data.objects.keys()
        (artifact_indicator, AS_indicator, directory_indicator, domain_indicator,
         domain_ip_indicator, email_addr_indicator, email_indicator, file_indicator,
         ip_indicator, mac_indicator, mutex_indicator, network_traffic_indicator, process_indicator, regkey_indicator, software_indicator, url_indicator,
         user_indicator, x509_indicator) = indicators
        (ntObj1, ntObj2, ntObj3, artifactObj1, ntObj4,
         emailObj, artifactObj2, fileObj1,
         procObj1, fileObj2, procObj2, procObj3, fileObj3, procObj4,
         fileObj4, dirObj1, artObj3, fileObj5, fileObj6, dirObj2, artObj4, fileObj7, *PEs,
         regkeyObj1, regkeyObj2, valueObj1, valueObj2, userObj1, regkeyObj3,
         artifactObj5, artifactObj6, artifactObj7,
         asnObj1, asnObj2,
         directoryObj3, directoryObj4, directoryObj5,
         domainIpObj1, domainIpObj2,
         softwareObj1, softwareObj2, softwareObj3,
         userObj2, userObj3, userObj4,
         x509Obj1, x509Obj2, x509Obj3,
         asAttr1, asAttr2,
         domainAttr1, domainAttr2, domainAttr3,
         emailAttr1, dnAttr1, emailAttr2, emailAttr3, dnAttr2, emailAttr4,
         ipAttr1, ipAttr2, ipAttr3,
         macAttr1, macAttr2, macAttr3,
         mutexAttr1, mutexAttr2, mutexAttr3,
         urlAttr1, urlAttr2, urlAttr3) = misp_content
        od_id = observed_data.id

        ########################################################################
        #                       NETWORK TRAFFIC OBJECTS.                       #
        ########################################################################
        self._assert_multiple_equal(
            ntObj1.name, ntObj2.name, ntObj3.name, ntObj4.name,
            'network-traffic'
        )
        nt1_id = f'{od_id} - {nt1}'
        self.assertEqual(ntObj1.uuid, uuid5(UUIDv4, nt1_id))
        self._check_wrapped_network_traffic_object(
            ntObj1, nt1_id, ipv4_4, ipv4_5, 8, (ntObj2.uuid, 'encapsulates')
        )
        nt2_id = f'{od_id} - {nt2}'
        self.assertEqual(ntObj2.uuid, uuid5(UUIDv4, nt2_id))
        self._check_wrapped_network_traffic_object(
            ntObj2, nt2_id, ipv4_4, ipv4_6, 9, (ntObj1.uuid, 'encapsulated-by'),
            indicator=network_traffic_indicator
        )
        nt3_id = f'{od_id} - {nt3}'
        self.assertEqual(ntObj3.uuid, uuid5(UUIDv4, nt3_id))
        self._check_wrapped_network_traffic_object(
            ntObj3, nt3_id, ipv4_7, ipv4_8, 9,
            (artifactObj1.uuid, 'source-sent'), (ntObj4.uuid, 'encapsulates'),
        )
        nt4_id = f'{od_id} - {nt4}'
        self.assertEqual(ntObj4.uuid, uuid5(UUIDv4, nt4_id))
        self._check_wrapped_network_traffic_object(
            ntObj4, nt4_id, ipv4_8, ipv4_9, 10,
            (artifactObj1.uuid, 'destination-sent'),
            (ntObj3.uuid, 'encapsulated-by'),
            indicator=network_traffic_indicator
        )
        artifact1_id = f'{od_id} - {artifact7}'
        self.assertEqual(artifactObj1.name, 'artifact')
        self.assertEqual(artifactObj1.uuid, uuid5(UUIDv4, artifact1_id))
        self._check_attributes_fields(
            'artifact', artifact1_id, *artifactObj1.attributes,
            indicator=artifact_indicator
        )

        ########################################################################
        #                         EMAIL MESSAGE OBJECT                         #
        ########################################################################
        email_id = f'{od_id} - {email_message}'
        self.assertEqual(emailObj.name, 'email')
        self.assertEqual(emailObj.uuid, uuid5(UUIDv4, email_id))
        received_header_ip, from_dn = self._check_wrapped_email_object(
            emailObj, email_id, email_addr5, email_addr6, email_addr7,
            artifactObj2.uuid, fileObj1.uuid, indicator=email_indicator
        )
        self._check_wrapped_attribute(
            received_header_ip, email_id, indicator_id=domain_ip_indicator.id
        )
        self._check_wrapped_attribute(
            from_dn, f'{email_id} - {email_addr5}',
            indicator_id=email_addr_indicator.id
        )
        self.assertEqual(artifactObj2.name, 'artifact')
        artifact2_id = f'{od_id} - {artifact4}'
        self.assertEqual(artifactObj2.uuid, uuid5(UUIDv4, artifact2_id))
        self.assertEqual(len(artifactObj2.attributes), 3)
        payload_bin, *artifactObj2_attributes = artifactObj2.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{artifact2_id} - payload_bin - {payload_data}')
        )
        self._check_wrapped_attributes(artifact2_id, *artifactObj2_attributes)
        self.assertEqual(fileObj1.name, 'file')
        file1_id = f'{od_id} - {file1}'
        self.assertEqual(fileObj1.uuid, uuid5(UUIDv4, file1_id))
        self._check_wrapped_attributes(file1_id, *fileObj1.attributes)

        ########################################################################
        #                           PROCESS OBJECTS                            #
        ########################################################################
        self._assert_multiple_equal(
            procObj1.name, procObj2.name, procObj3.name, procObj4.name, "process"
        )
        self._assert_multiple_equal(fileObj2.name, fileObj3.name, "file")
        process1_id = f"{od_id} - {process1}"
        self.assertEqual(procObj1.uuid, uuid5(UUIDv4, process1_id))
        self.assertEqual(len(procObj1.attributes), 3)
        self._check_attributes_fields(
            'process', process1_id, *procObj1.attributes,
            indicator=process_indicator
        )
        self.assertEqual(len(procObj1.references), 3)
        file_ref, parent_ref, child_ref = procObj1.references
        file_ref.relationship_type = "executes"
        parent_ref.relationship_type = "child-of"
        child_ref.relationship_type = "parent-of"
        process2_id = f"{od_id} - {process2}"
        self._assert_multiple_equal(
            parent_ref.referenced_uuid, procObj2.uuid, uuid5(UUIDv4, process2_id)
        )
        self.assertEqual(len(procObj2.attributes), 6)
        self._check_wrapped_attributes(process2_id, *procObj2.attributes)
        self.assertEqual(len(procObj2.references), 1)
        binary_ref = procObj2.references[0]
        binary_ref.relationship_type = "executes"
        file2_id = f"{od_id} - {file7}"
        self._assert_multiple_equal(
            file_ref.referenced_uuid, fileObj2.uuid, uuid5(UUIDv4, file2_id)
        )
        self.assertEqual(len(fileObj2.attributes), 4)
        self._check_wrapped_attributes(file2_id, *fileObj2.attributes)
        process3_id = f"{od_id} - {process3}"
        self._assert_multiple_equal(
            child_ref.referenced_uuid, procObj3.uuid, uuid5(UUIDv4, process3_id)
        )
        self.assertEqual(len(procObj3.attributes), 2)
        self._check_wrapped_attributes(process3_id, *procObj3.attributes)
        file3_id = f"{od_id} - {file6}"
        self._assert_multiple_equal(
            binary_ref.referenced_uuid, fileObj3.uuid, uuid5(UUIDv4, file3_id)
        )
        self.assertEqual(len(fileObj3.attributes), 4)
        self._check_wrapped_attributes(file3_id, *fileObj3.attributes)
        process4_id = f"{od_id} - {process4}"
        self.assertEqual(procObj4.uuid, uuid5(UUIDv4, process4_id))
        self.assertEqual(len(procObj4.attributes), 3)
        self._check_wrapped_attributes(process4_id, *procObj4.attributes)

        ########################################################################
        #                           FILE OBJECTS                               #
        ########################################################################
        self._assert_multiple_equal(
            fileObj4.name, fileObj5.name, fileObj6.name, fileObj7.name, "file"
        )
        self._assert_multiple_equal(dirObj1.name, dirObj2.name, "directory")
        self._assert_multiple_equal(artObj3.name, artObj4.name, "artifact")
        file4_id = f"{od_id} - {file2}"
        self.assertEqual(len(fileObj4.attributes), 6)
        self._check_attributes_fields(
            'file', file4_id, *fileObj4.attributes, indicator=file_indicator
        )
        self.assertEqual(len(fileObj4.references), 1)
        parent_ref = fileObj4.references[0]
        self.assertEqual(parent_ref.relationship_type, "contained-in")
        directory1_id = f"{od_id} - {directory4}"
        self._assert_multiple_equal(
            parent_ref.referenced_uuid, dirObj1.uuid, uuid5(UUIDv4, directory1_id)
        )
        self.assertEqual(len(dirObj1.attributes), 1)
        self._check_wrapped_attributes(directory1_id, *dirObj1.attributes)
        artifact3_id = f"{od_id} - {artifact5}"
        self.assertEqual(artObj3.uuid, uuid5(UUIDv4, artifact3_id))
        self.assertEqual(len(artObj3.attributes), 5)
        payload_bin, *artObj3_attributes = artObj3.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f"{artifact3_id} - payload_bin - {payload_data}"),
        )
        self._check_wrapped_attributes(artifact3_id, *artObj3_attributes)
        self.assertEqual(len(artObj3.references), 1)
        content_ref = artObj3.references[0]
        self.assertEqual(content_ref.relationship_type, "content-of")
        self._assert_multiple_equal(
            content_ref.referenced_uuid, fileObj4.uuid, uuid5(UUIDv4, file4_id)
        )
        file5_id = f"{od_id} - {file3}"
        self.assertEqual(fileObj5.uuid, uuid5(UUIDv4, file5_id))
        self.assertEqual(len(fileObj5.attributes), 3)
        self._check_wrapped_attributes(file5_id, *fileObj5.attributes)
        self.assertEqual(len(fileObj5.references), 2)
        contains_file_ref, contains_directory_ref = fileObj5.references
        self._assert_multiple_equal(
            contains_file_ref.relationship_type,
            contains_directory_ref.relationship_type,
            "contains"
        )
        file6_id = f"{od_id} - {file4}"
        self.assertEqual(len(fileObj6.attributes), 6)
        self._check_attributes_fields(
            'file', file6_id, *fileObj6.attributes, indicator=file_indicator
        )
        self.assertEqual(len(fileObj6.references), 1)
        parent_ref = fileObj6.references[0]
        self.assertEqual(parent_ref.relationship_type, "contained-in")
        directory2_id = f"{od_id} - {directory5}"
        self._assert_multiple_equal(
            contains_directory_ref.referenced_uuid, parent_ref.referenced_uuid,
            dirObj2.uuid, uuid5(UUIDv4, directory2_id)
        )
        self.assertEqual(len(dirObj2.attributes), 1)
        self._check_wrapped_attributes(directory2_id, *dirObj2.attributes)
        artifact4_id = f"{od_id} - {artifact6}"
        self.assertEqual(artObj4.uuid, uuid5(UUIDv4, artifact4_id))
        self.assertEqual(len(artObj4.attributes), 5)
        payload_bin, *artObj4_attributes = artObj4.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f"{artifact4_id} - payload_bin - {payload_data}")
        )
        self._check_wrapped_attributes(artifact4_id, *artObj4_attributes)
        self.assertEqual(len(artObj4.references), 1)
        content_ref = artObj4.references[0]
        self.assertEqual(content_ref.relationship_type, "content-of")
        self._assert_multiple_equal(
            contains_file_ref.referenced_uuid, content_ref.referenced_uuid,
            fileObj6.uuid, uuid5(UUIDv4, file6_id)
        )
        file7_id = f"{od_id} - {file5}"
        self.assertEqual(fileObj7.uuid, uuid5(UUIDv4, file7_id))
        self.assertEqual(len(fileObj7.attributes), 7)
        self._check_wrapped_attributes(file7_id, *fileObj7.attributes)
        self.assertEqual(len(fileObj7.references), 1)
        pe_reference = fileObj7.references[0]
        self.assertEqual(pe_reference.relationship_type, "includes")
        peObj, *sections = PEs
        pe_id = f"{file7_id} - windows-pebinary-ext"
        self.assertEqual(peObj.name, "pe")
        self._assert_multiple_equal(
            pe_reference.referenced_uuid, peObj.uuid, uuid5(UUIDv4, pe_id)
        )
        self.assertEqual(len(peObj.attributes), 3)
        self._check_wrapped_attributes(pe_id, *peObj.attributes)
        self.assertEqual(len(peObj.references), len(sections))
        for section_ref, section in zip(peObj.references, enumerate(sections)):
            index, section_object = section
            object_id = f"{pe_id} - sections - {index}"
            self.assertEqual(section_ref.relationship_type, "includes")
            self._assert_multiple_equal(
                section_ref.referenced_uuid, section_object.uuid,
                uuid5(UUIDv4, object_id)
            )
            self.assertEqual(section_object.name, "pe-section")
            self.assertEqual(len(section_object.attributes), 4)
            self._check_wrapped_attributes(object_id, *section_object.attributes)

        ########################################################################
        #                         REGISTRY KEY OBJECTS                         #
        ########################################################################
        self._assert_multiple_equal(
            regkeyObj1.name, regkeyObj2.name, regkeyObj3.name, "registry-key"
        )
        self._assert_multiple_equal(
            valueObj1.name, valueObj2.name, "registry-key-value"
        )
        regkey1_id = f"{od_id} - {regkey1}"
        self.assertEqual(regkeyObj1.uuid, uuid5(UUIDv4, regkey1_id))
        self.assertEqual(len(regkeyObj1.attributes), 5)
        self._check_wrapped_attributes(regkey1_id, *regkeyObj1.attributes)
        regkey2_id = f"{od_id} - {regkey2}"
        self.assertEqual(len(regkeyObj2.attributes), 2)
        self._check_attributes_fields(
            'windows-registry-key', regkey2_id, *regkeyObj2.attributes,
            indicator=regkey_indicator
        )
        self.assertEqual(len(regkeyObj2.references), 2)
        for value_ref, value in zip(regkeyObj2.references, enumerate((valueObj1, valueObj2))):
            self.assertEqual(value_ref.relationship_type, "contains")
            index, value_object = value
            value_id = f"{regkey2_id} - values - {index}"
            self._assert_multiple_equal(
                value_ref.referenced_uuid, value_object.uuid, uuid5(UUIDv4, value_id)
            )
            self.assertEqual(len(value_object.attributes), 3)
            self._check_wrapped_attributes(value_id, *value_object.attributes)
        self.assertEqual(userObj1.name, "user-account")
        user1_id = f"{od_id} - {user1}"
        self.assertEqual(userObj1.uuid, uuid5(UUIDv4, user1_id))
        self.assertEqual(len(userObj1.attributes), 4)
        self._check_wrapped_attributes(user1_id, *userObj1.attributes)
        self.assertEqual(len(userObj1.references), 1)
        creates_ref = userObj1.references[0]
        self.assertEqual(creates_ref.relationship_type, "creates")
        self._assert_multiple_equal(
            creates_ref.referenced_uuid, regkeyObj2.uuid, uuid5(UUIDv4, regkey2_id)
        )
        regkey3_id = f"{od_id} - {regkey3}"
        self.assertEqual(regkeyObj3.uuid, uuid5(UUIDv4, regkey3_id))
        self.assertEqual(len(regkeyObj3.attributes), 5)
        self._check_wrapped_attributes(regkey3_id, *regkeyObj3.attributes)

        ########################################################################
        #                           ARTIFACT OBJECTS                           #
        ########################################################################
        self._assert_multiple_equal(
            artifactObj5.name, artifactObj6.name, artifactObj7.name, "artifact"
        )
        artifact5_id = f"{od_id} - {artifact1}"
        self.assertEqual(artifactObj5.uuid, uuid5(UUIDv4, artifact5_id))
        self.assertEqual(len(artifactObj5.attributes), 6)
        payload_bin, *artifactObj5_attributes = artifactObj5.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f"{artifact5_id} - payload_bin - {payload_data}"),
        )
        self._check_wrapped_attributes(artifact5_id, *artifactObj5_attributes)
        artifact6_id = f"{od_id} - {artifact2}"
        self.assertEqual(artifactObj6.uuid, uuid5(UUIDv4, artifact6_id))
        self._check_attributes_fields(
            'artifact', artifact6_id, *artifactObj6.attributes,
            indicator=artifact_indicator
        )
        artifact7_id = f"{od_id} - {artifact3}"
        self.assertEqual(artifactObj7.uuid, uuid5(UUIDv4, artifact7_id))
        self.assertEqual(len(artifactObj7.attributes), 6)
        payload_bin, *artifactObj7_attributes = artifactObj7.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f"{artifact7_id} - payload_bin - {payload_data}"),
        )
        self._check_wrapped_attributes(artifact7_id, *artifactObj7_attributes)

        ########################################################################
        #                      AUTONOMOUS SYSTEM OBJECTS.                      #
        ########################################################################
        self._assert_multiple_equal(asnObj1.name, asnObj2.name, "asn")
        as1_id = f"{od_id} - {AS1}"
        self.assertEqual(asnObj1.uuid, uuid5(UUIDv4, as1_id))
        self._check_as_fields(
            asnObj1, observed_data.objects[AS1], as1_id, indicator=AS_indicator
        )
        as2_id = f"{od_id} - {AS3}"
        self.assertEqual(asnObj2.uuid, uuid5(UUIDv4, as2_id))
        self._check_wrapped_attributes(as2_id, *asnObj2.attributes)

        ########################################################################
        #                        DIRECTORY OBJECTS.                            #
        ########################################################################
        self._assert_multiple_equal(
            directoryObj3.name, directoryObj4.name,
            directoryObj5.name, 'directory'
        )
        directory3_id = f'{od_id} - {directory1}'
        self.assertEqual(directoryObj3.uuid, uuid5(UUIDv4, directory3_id))
        self.assertEqual(len(directoryObj3.attributes), 5)
        self._check_wrapped_attributes(directory3_id, *directoryObj3.attributes)
        directory4_id = f'{od_id} - {directory2}'
        self.assertEqual(directoryObj4.uuid, uuid5(UUIDv4, directory4_id))
        self.assertEqual(len(directoryObj4.attributes), 5)
        self._check_attributes_fields(
            'directory', directory4_id, *directoryObj4.attributes,
            indicator=directory_indicator
        )
        directory5_id = f'{od_id} - {directory3}'
        self.assertEqual(directoryObj5.uuid, uuid5(UUIDv4, directory5_id))
        self.assertEqual(len(directoryObj5.attributes), 5)
        self._check_wrapped_attributes(directory5_id, *directoryObj5.attributes)

        ########################################################################
        #                           DOMAIN-IP OBJECT                           #
        ########################################################################
        self._assert_multiple_equal(
            domainIpObj1.name, domainIpObj2.name, 'domain-ip'
        )
        domainIp1_id = f'{od_id} - {domain4}'
        self._check_domain_ip_fields(
            domainIpObj1, observed_data.objects[domain4],
            observed_data.objects[ipv4_1], observed_data.objects[ipv6_1],
            domainIp1_id, f'{domainIp1_id} - {ipv4_1}',
            f'{domainIp1_id} - {ipv6_1}', indicator=domain_ip_indicator
        )
        domainIp2_id = f'{od_id} - {domain5}'
        self.assertEqual(domainIpObj2.uuid, uuid5(UUIDv4, domainIp2_id))
        self.assertEqual(len(domainIpObj2.attributes), 1)
        domainAttribute2 = domainIpObj2.attributes[0]
        self.assertEqual(
            domainAttribute2.uuid,
            uuid5(UUIDv4, f'{domainIp2_id} - domain - {domainAttribute2.value}')
        )
        self.assertEqual(len(domainIpObj2.references), 1)
        alias_ref = domainIpObj2.references[0]
        self.assertEqual(alias_ref.relationship_type, 'alias-of')
        self._assert_multiple_equal(
            alias_ref.referenced_uuid, domainIpObj1.uuid
        )

        ########################################################################
        #                           SOFTWARE OBJECTS                           #
        ########################################################################
        self._assert_multiple_equal(
            softwareObj1.name, softwareObj2.name, softwareObj3.name, "software"
        )
        software1_id = f"{od_id} - {software1}"
        self.assertEqual(softwareObj1.uuid, uuid5(UUIDv4, software1_id))
        self.assertEqual(len(softwareObj1.attributes), 4)
        self._check_wrapped_attributes(software1_id, *softwareObj1.attributes)
        software2_id = f"{od_id} - {software2}"
        self.assertEqual(softwareObj2.uuid, uuid5(UUIDv4, software2_id))
        self.assertEqual(len(softwareObj2.attributes), 4)
        self._check_attributes_fields(
            'software', software2_id, *softwareObj2.attributes,
            indicator=software_indicator
        )
        software3_id = f"{od_id} - {software3}"
        self.assertEqual(softwareObj3.uuid, uuid5(UUIDv4, software3_id))
        self.assertEqual(len(softwareObj3.attributes), 8)
        self._check_wrapped_attributes(software3_id, *softwareObj3.attributes)

        ########################################################################
        #                         USER-ACCOUNT OBJECTS                         #
        ########################################################################
        self._assert_multiple_equal(
            userObj2.name, userObj3.name, userObj4.name, "user-account"
        )
        user_account2_id = f"{od_id} - {user_account2}"
        self.assertEqual(userObj2.uuid, uuid5(UUIDv4, user_account2_id))
        self.assertEqual(len(userObj2.attributes), 11)
        self._check_attributes_fields(
            'email-addr', user_account2_id, *userObj2.attributes,
            indicator=email_addr_indicator
        )
        user_account3_id = f"{od_id} - {user_account3}"
        self.assertEqual(userObj3.uuid, uuid5(UUIDv4, user_account3_id))
        self.assertEqual(len(userObj3.attributes), 4)
        self._check_attributes_fields(
            'user-account', user_account3_id, *userObj3.attributes,
            indicator=user_indicator
        )
        user_account4_id = f"{od_id} - {user_account4}"
        self.assertEqual(userObj4.uuid, uuid5(UUIDv4, user_account4_id))
        self.assertEqual(len(userObj4.attributes), 11)
        self._check_attributes_fields(
            'email-addr', user_account4_id, *userObj4.attributes,
            indicator=email_addr_indicator
        )

        ########################################################################
        #                             X509 OBJECTS                             #
        ########################################################################
        self._assert_multiple_equal(x509Obj1.name, x509Obj2.name, x509Obj3.name, "x509")
        x509_1_id = f"{od_id} - {x509_cert1}"
        self.assertEqual(x509Obj1.uuid, uuid5(UUIDv4, x509_1_id))
        self.assertEqual(len(x509Obj1.attributes), 14)
        self._check_attributes_fields(
            'x509-certificate', x509_1_id, *x509Obj1.attributes,
            indicator=x509_indicator
        )
        x509_2_id = f"{od_id} - {x509_cert2}"
        self.assertEqual(x509Obj2.uuid, uuid5(UUIDv4, x509_2_id))
        self.assertEqual(len(x509Obj2.attributes), 14)
        self._check_wrapped_attributes(x509_2_id, *x509Obj2.attributes)
        x509_3_id = f"{od_id} - {x509_cert3}"
        self.assertEqual(x509Obj3.uuid, uuid5(UUIDv4, x509_3_id))
        self.assertEqual(len(x509Obj3.attributes), 14)
        self._check_wrapped_attributes(x509_3_id, *x509Obj3.attributes)

        ########################################################################
        #                     AUTONOMOUS SYSTEM ATTRIBUTES                     #
        ########################################################################
        self._assert_multiple_equal(asAttr1.type, asAttr2.type, "AS")
        self.assertFalse(asAttr1.to_ids)
        self.assertEqual(asAttr1.uuid, uuid5(UUIDv4, f"{od_id} - {AS2}"))
        self.assertFalse(asAttr2.to_ids)
        self.assertEqual(asAttr2.uuid, uuid5(UUIDv4, f"{od_id} - {AS4}"))

        ########################################################################
        #                          DOMAIN ATTRIBUTES.                          #
        ########################################################################
        self._assert_multiple_equal(
            domainAttr1.type, domainAttr2.type, domainAttr3.type, "domain"
        )
        self.assertTrue(domainAttr1.to_ids)
        self.assertEqual(
            domainAttr1.uuid,
            uuid5(UUIDv4, f"{domain_indicator.id} - {od_id} - {domain1}")
        )
        self.assertFalse(domainAttr2.to_ids)
        self.assertEqual(domainAttr2.uuid, uuid5(UUIDv4, f"{od_id} - {domain2}"))
        self.assertFalse(domainAttr3.to_ids)
        self.assertEqual(domainAttr3.uuid, uuid5(UUIDv4, f"{od_id} - {domain3}"))

        ########################################################################
        #                           EMAIL ATTRIBUTES                           #
        ########################################################################
        self._assert_multiple_equal(
            emailAttr1.type, emailAttr2.type, emailAttr3.type, emailAttr4.type, "email"
        )
        self._assert_multiple_equal(
            dnAttr1.type, dnAttr2.type, "email-dst-display-name"
        )
        email1_id = f"{od_id} - {email_addr1}"
        self.assertTrue(emailAttr1.to_ids)
        self.assertEqual(
            emailAttr1.uuid,
            uuid5(UUIDv4, f"{email_addr_indicator.id} - {email1_id} - email - {emailAttr1.value}")
        )
        self.assertTrue(dnAttr1.to_ids)
        self.assertEqual(
            dnAttr1.uuid,
            uuid5(UUIDv4, f"{email_addr_indicator.id} - {email1_id} - email-dst-display-name - {dnAttr1.value}"),
        )
        self.assertFalse(emailAttr2.to_ids)
        self.assertEqual(emailAttr2.uuid, uuid5(UUIDv4, f"{od_id} - {email_addr2}"))
        email3_id = f"{od_id} - {email_addr3}"
        self.assertFalse(emailAttr3.to_ids)
        self.assertEqual(
            emailAttr3.uuid, uuid5(UUIDv4, f"{email3_id} - email - {emailAttr3.value}")
        )
        self.assertFalse(dnAttr2.to_ids)
        self.assertEqual(
            dnAttr2.uuid,
            uuid5(UUIDv4, f"{email3_id} - email-dst-display-name - {dnAttr2.value}"),
        )
        self.assertFalse(emailAttr4.to_ids)
        self.assertEqual(emailAttr4.uuid, uuid5(UUIDv4, f"{od_id} - {email_addr4}"))

        ########################################################################
        #                            IP ATTRIBUTES.                            #
        ########################################################################
        self._assert_multiple_equal(ipAttr1.type, ipAttr2.type, ipAttr3.type, "ip-dst")
        self.assertTrue(ipAttr1.to_ids)
        self.assertEqual(ipAttr1.uuid, uuid5(UUIDv4, f"{ip_indicator.id} - {od_id} - {ipv4_2}"))
        self.assertFalse(ipAttr2.to_ids)
        self.assertEqual(ipAttr2.uuid, uuid5(UUIDv4, f"{od_id} - {ipv4_3}"))
        self.assertFalse(ipAttr3.to_ids)
        self.assertEqual(ipAttr3.uuid, uuid5(UUIDv4, f"{od_id} - {ipv6_2}"))

        ########################################################################
        #                            MAC ATTRIBUTES                            #
        ########################################################################
        self._assert_multiple_equal(
            macAttr1.type, macAttr2.type, macAttr3.type, "mac-address"
        )
        self.assertTrue(macAttr1.to_ids)
        self.assertEqual(macAttr1.uuid, uuid5(UUIDv4, f"{mac_indicator.id} - {od_id} - {mac1}"))
        self.assertFalse(macAttr2.to_ids)
        self.assertEqual(macAttr2.uuid, uuid5(UUIDv4, f"{od_id} - {mac2}"))
        self.assertFalse(macAttr3.to_ids)
        self.assertEqual(macAttr3.uuid, uuid5(UUIDv4, f"{od_id} - {mac3}"))

        ########################################################################
        #                           MUTEX ATTRIBUTES                           #
        ########################################################################
        self._assert_multiple_equal(
            mutexAttr1.type, mutexAttr2.type, mutexAttr3.type, "mutex"
        )
        self.assertTrue(mutexAttr1.to_ids)
        self.assertEqual(mutexAttr1.uuid, uuid5(UUIDv4, f"{mutex_indicator.id} - {od_id} - {mutex1}"))
        self.assertFalse(mutexAttr2.to_ids)
        self.assertEqual(mutexAttr2.uuid, uuid5(UUIDv4, f"{od_id} - {mutex2}"))
        self.assertFalse(mutexAttr3.to_ids)
        self.assertEqual(mutexAttr3.uuid, uuid5(UUIDv4, f"{od_id} - {mutex3}"))

        ########################################################################
        #                            URL ATTRIBUTES                            #
        ########################################################################
        self._assert_multiple_equal(urlAttr1.type, urlAttr2.type, urlAttr3.type, "url")
        self.assertTrue(urlAttr1.to_ids)
        self.assertEqual(urlAttr1.uuid, uuid5(UUIDv4, f"{url_indicator.id} - {od_id} - {url1}"))
        self.assertFalse(urlAttr2.to_ids)
        self.assertEqual(urlAttr2.uuid, uuid5(UUIDv4, f"{od_id} - {url2}"))
        self.assertFalse(urlAttr3.to_ids)
        self.assertEqual(urlAttr3.uuid, uuid5(UUIDv4, f"{od_id} - {url3}"))

    def test_stix20_bundle_with_x509_objects_and_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_x509_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data1, observed_data2, indicator = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects
        self._check_x509_object(
            multiple1, observed_data1, '0', indicator=indicator
        )
        self._check_x509_object(multiple2, observed_data1, '1')
        self._check_x509_object(single, observed_data2)

    ########################################################################
    #                    STANDALONE INDICATOR TESTS                        #
    ########################################################################

    def test_stix20_bundle_with_artifact_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_artifact_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 1)
        artifact_object = misp_content[0]
        self.assertEqual(artifact_object.name, 'artifact')
        self.assertEqual(artifact_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(artifact_object.timestamp, indicator.modified)
        self.assertEqual(len(artifact_object.attributes), 5)
        self._check_artifact_indicator(indicator, *artifact_object.attributes)
        self._populate_ext_indicator_documentation(
            misp_object=artifact_object, indicator=indicator
        )

    def test_stix20_bundle_with_as_indicators(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_as_indicators()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator1, indicator2 = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 2)
        asn_object, as_attribute = misp_content
        self._check_asn_indicator_object(indicator1, asn_object)
        self._check_as_indicator_attribute(indicator2, as_attribute)
        self._populate_ext_indicator_documentation(
            misp_object=asn_object, indicator=indicator1
        )
        self._populate_ext_indicator_documentation(
            attribute=as_attribute, indicator=indicator2
        )

    def test_stix20_bundle_with_domain_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 1)
        self._check_domain_indicator_attribute(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            attribute=misp_content[0], indicator=indicator
        )

    def test_stix20_bundle_with_domain_ip_indicators(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_domain_ip_indicators()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator1, indicator2 = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 2)
        domain_ip_object1, domain_ip_object2 = misp_content
        self._check_domain_ip_indicator_object(indicator1, domain_ip_object1)
        self._check_domain_ip_indicator_object(indicator2, domain_ip_object2)
        self._populate_ext_indicator_documentation(
            misp_object=domain_ip_object1, indicator=indicator1
        )

    def test_stix20_bundle_with_directory_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_directory_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 1)
        self._check_directory_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            misp_object=misp_content[0], indicator=indicator
        )

    def test_stix20_bundle_with_email_address_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_email_address_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 1)
        self._check_email_address_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            attribute=misp_content[0], indicator=indicator
        )

    def test_stix20_bundle_with_email_message_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_email_message_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 1)
        self._check_email_message_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            misp_object=misp_content[0], indicator=indicator
        )

    def test_stix20_bundle_with_file_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_file_indicators()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, file_indicator, file_pe_indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 4)
        file_object, *file_pe_objects = misp_content
        self._check_file_indicator(file_indicator, file_object)
        self._check_file_pe_indicator(file_pe_indicator, *file_pe_objects)
        self._populate_ext_indicator_documentation(
            misp_object=file_object, indicator=file_indicator
        )

    def test_stix20_bundle_with_ip_address_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_ip_address_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 1)
        self._check_ip_address_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            attribute=misp_content[0], indicator=indicator
        )

    def test_stix20_bundle_with_mac_address_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_mac_address_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 1)
        self._check_mac_address_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            attribute=misp_content[0], indicator=indicator
        )

    def test_stix20_bundle_with_mutex_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_mutex_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 1)
        self._check_mutex_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            attribute=misp_content[0], indicator=indicator
        )

    def test_stix20_bundle_with_network_traffic_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_network_traffic_indicators()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, traffic_indicator, socket_indicator, mac_indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 3)
        network_traffic, network_socket, mac_socket = misp_content
        self._check_network_traffic_indicator(traffic_indicator, network_traffic)
        self._check_network_socket_indicator(socket_indicator, network_socket)
        self._check_network_socket_indicator_with_mac_addresses(
            mac_indicator, mac_socket
        )
        self._populate_ext_indicator_documentation(
            misp_object=network_traffic, indicator=traffic_indicator
        )
        self._populate_ext_indicator_documentation(
            misp_object=network_socket, indicator=socket_indicator
        )

    def test_stix20_bundle_with_process_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_process_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 1)
        self._check_process_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            misp_object=misp_content[0], indicator=indicator
        )

    def test_stix20_bundle_with_registry_key_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_registry_key_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, regkey_indicator, regkey_value_indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 4)
        regkey_object, *regkey_value_objects = misp_content
        self._check_registry_key_indicator(regkey_indicator, regkey_object)
        self._check_registry_key_value_indicator(
            regkey_value_indicator, *regkey_value_objects
        )
        self._populate_ext_indicator_documentation(
            misp_object=regkey_object, indicator=regkey_indicator
        )

    def test_stix20_bundle_with_software_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_software_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 1)
        self._check_software_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            misp_object=misp_content[0], indicator=indicator
        )

    def test_stix20_bundle_with_url_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_url_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 1)
        self._check_url_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            attribute=misp_content[0], indicator=indicator
        )

    def test_stix20_bundle_with_user_account_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_user_account_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 1)
        self._check_user_account_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            misp_object=misp_content[0], indicator=indicator
        )

    def test_stix20_bundle_with_x509_indicator(self):
        bundle = TestExternalSTIX20Bundles.get_bundle_with_x509_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_content = self._check_misp_event_features(event, report)
        self.assertEqual(len(misp_content), 1)
        self._check_x509_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            misp_object=misp_content[0], indicator=indicator
        )
