#!/usr/bin/env python
# -*- coding: utf-8 -*-

import json
import re
from .test_external_stix21_bundles import (
    TestExternalSTIX21Bundles, TLP_1_0_EXPECTED_TAGS, TLP_2_0_EXPECTED_TAGS)
from ._test_stix import TestSTIX21
from ._test_stix_import import (
    SANITISED_PRODUCER, SANITISED_TAG_VALUE, SMUGGLING_PRODUCER,
    SMUGGLING_TAG_VALUE, TestExternalSTIX2Import, TestSTIX21Import,
    UUIDv4, MISP_org_uuid)
from copy import deepcopy
from datetime import datetime, timezone
from stix2.v21 import Bundle, DomainName, Grouping, ObservedData, Software
from uuid import uuid5

_ACS_EXTENSION_ID = 'extension-definition--3a65884d-005a-4290-8335-cb2d778a83ce'


class TestExternalSTIX21Import(TestExternalSTIX2Import, TestSTIX21, TestSTIX21Import):

    def test_shared_domain_attribute_timeline(self):
        self._check_shared_observable_timeline(DomainName(value='example.test'), 'attributes')

    def test_shared_software_object_timeline(self):
        self._check_shared_observable_timeline(Software(name='Example Editor'), 'objects')

    def _check_shared_observable_timeline(self, observable, collection):
        def date(day):
            return datetime(2026, 1, day, tzinfo=timezone.utc)

        # The first observation's dates equal its modification timestamp,
        # so it produces no explicit first_seen/last_seen on its own.
        observations = [ObservedData(
            created=date(modified), modified=date(modified),
            first_observed=date(first), last_observed=date(last),
            number_observed=1 if first == last else 2, object_refs=[observable.id]
        ) for first, last, modified in ((4, 4, 4), (2, 6, 7), (3, 5, 8))]
        grouping = Grouping(
            name='Shared observable', context='unspecified',
            object_refs=[item.id for item in observations] + [observable.id]
        )
        self.parser.load_stix_bundle(Bundle(grouping, *observations, observable))
        self.parser.parse_stix_bundle()
        self.assertFalse(self.parser.errors, self.parser.errors)
        item, = getattr(self.parser.misp_event, collection)
        self.assertEqual(item.first_seen, date(2))
        self.assertEqual(item.last_seen, date(6))
        self.assertEqual(item.timestamp, date(8))
        for observation in observations:
            self.assertIn(observation.id, item.comment)

    ############################################################################
    #                         MISP EVENT IMPORT TESTS.                         #
    ############################################################################

    def _check_acs_marking_features(self, meta, definition):
        for key, value in definition.items():
            if key == 'extension_type':
                continue
            if key == 'access_privilege':
                access_privileges = []
                for privilege in value:
                    action = privilege['privilege_action']
                    access_privileges.append(action)
                    feature = f'access_privilege.{action}'
                    self.assertEqual(
                        meta[f'{feature}.rule_effect'], privilege['rule_effect']
                    )
                    for scope, scopes in privilege['privilege_scope'].items():
                        self.assertEqual(
                            meta[f'{feature}.privilege_scope.{scope}'], scopes
                        )
                self.assertEqual(
                    meta['access_privilege.privilege_action'],
                    access_privileges
                )
                continue
            if key == 'control_set':
                for feature, control in value.items():
                    self.assertEqual(meta[f'control_set.{feature}'], control)
                continue
            self.assertEqual(meta[key], value)

    def test_stix21_empty_bundle_does_not_crash(self):
        # an empty bundle - a TAXII poll that returned no new content, or one
        # whose objects all failed validation - has no `objects` property in
        # STIX 2.1, so `bundle.objects` raised AttributeError and escaped the
        # `stix_2_to_misp` entry point as a traceback instead of a result dict.
        from misp_stix_converter import stix_2_to_misp
        from pathlib import Path
        from tempfile import TemporaryDirectory
        empty_bundle = (
            '{"type": "bundle", '
            '"id": "bundle--5b8e0f9a-0000-4000-8000-0000000000e0", '
            '"spec_version": "2.1", "objects": []}'
        )
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'empty.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                f.write(empty_bundle)
            results = stix_2_to_misp(filename, output_dir=Path(tmp_dir))
        self.assertNotIn('errors', results)
        self.assertEqual(results['success'], 1)

    def test_stix21_parse_stix_content_raises_a_catchable_error(self):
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

    def test_stix21_parsing_before_loading_raises_a_catchable_error(self):
        # same `sys.exit()` class of defect on the call-order guard
        from misp_stix_converter import MissingSTIXContentError
        with self.assertRaises(MissingSTIXContentError):
            self.parser.parse_stix_bundle()

    def test_stix21_entry_point_returns_error_dict_when_parsing_fails(self):
        # only the loading call was guarded - a crash in the parsing stage
        # escaped `stix_2_to_misp` as a traceback instead of the documented
        # error dict.
        from misp_stix_converter import stix_2_to_misp
        from misp_stix_converter.stix2misp.external_stix2_to_misp import (
            ExternalSTIX2toMISPParser)
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_attributes()
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'external.stix21.json'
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

    def test_stix21_dropped_objects_are_reported_without_debug(self):
        # objects the parser failed to load were recorded as errors, but
        # `_generate_traceback` only attached them when `debug` was set - the
        # default result was a bare `{'success': 1}` for a conversion that
        # dropped content, leaving no signal that the MISP event is an
        # incomplete rendering of the bundle.
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_attributes()
        results = self._import_bundle_with_unloadable_objects(bundle)
        self.assertTrue(
            any(
                'x-unloadable-type-0' in error
                for error in results['errors'][bundle.id]
            )
        )

    def test_stix21_debug_only_controls_the_errors_verbosity(self):
        # `debug` selects how much detail is reported, not whether failures
        # are reported at all: the default summary is deduplicated, capped -
        # a hostile bundle can produce an error per object - and names the
        # number of errors left out.
        from misp_stix_converter.abstract import _DIAGNOSTICS_LIMIT
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_attributes()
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

    def test_stix21_warnings_are_capped_like_errors(self):
        # A warning names the id or tag it is about, so a hostile bundle
        # produces a distinct warning per object: `diagnostics` caps them the
        # way it caps errors - the first recorded, a tail naming the rest -
        # with the totals taken before the cap. `debug` lifts both caps on the
        # entry result, which carries no totals.
        from misp_stix_converter.abstract import _DIAGNOSTICS_LIMIT
        count = _DIAGNOSTICS_LIMIT + 2
        bundle = TestExternalSTIX21Bundles.get_bundle_with_duplicate_object_ids()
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

    def test_stix2_cli_aggregation_keeps_both_errors_and_warnings(self):
        # the CLI aggregation wrote errors then warnings into the same `fails`
        # entry, keyed on the same identifier - now that both are reported
        # without `debug`, the warnings overwrote the errors the entry exists
        # to surface.
        from misp_stix_converter.misp_stix_converter import (
            _process_stix_to_misp_instance)
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch
        identifier = 'bundle--5b8e0f9a-0000-4000-8000-0000000000e1'
        traceback = {
            'pymisp_errors': {identifier: 'MISP refused the event'},
            'errors': {identifier: ['Unable to load STIX object type: x-nope']},
            'warnings': {identifier: ['The Internal parser was selected']}
        }
        args = SimpleNamespace(
            classification=None, cluster_distribution=0,
            cluster_sharing_group=None, debug=False, distribution=0,
            file=[Path('bundle.json')], galaxies_as_tags=False,
            max_input_size=None, no_force_contextual_data=False,
            org_uuid=MISP_org_uuid,
            producer=None, sharing_group=None, single_event=False,
            title=None, version='2'
        )
        with patch(
                'misp_stix_converter.misp_stix_converter.'
                '_get_stix_ingestion_method',
                return_value=lambda *_, **__: traceback):
            results = _process_stix_to_misp_instance(None, args)
        self.assertEqual(
            results['fails'][identifier],
            (
                'Unable to load STIX object type: x-nope',
                'The Internal parser was selected'
            )
        )

    def _dispatch_stix_to_misp_with_environment(
            self, environ, config=None, url=None, api_key=None):
        from misp_stix_converter.misp_stix_converter import _stix_to_misp
        from types import SimpleNamespace
        from unittest.mock import patch
        args = SimpleNamespace(
            config=config, url=url, api_key=api_key, skip_ssl=False
        )
        prefix = 'misp_stix_converter.misp_stix_converter.'
        with patch.dict('os.environ', environ, clear=True), \
                patch(f'{prefix}PyMISP') as pymisp, \
                patch(f'{prefix}_process_stix_to_misp_instance') as instance, \
                patch(f'{prefix}_process_stix_to_misp_files') as files:
            _stix_to_misp(args)
        return pymisp, instance, files

    def test_stix2_cli_environment_variables_reach_the_misp_connection(self):
        # `--api-key` carries the authentication key on argv, where any local
        # user can read it from the process list - the environment variables
        # are the path that keeps it off the command line.
        pymisp, instance, files = self._dispatch_stix_to_misp_with_environment(
            {'MISP_URL': 'https://misp.example', 'MISP_API_KEY': 'secret'}
        )
        pymisp.assert_called_once_with('https://misp.example', 'secret', True)
        instance.assert_called_once()
        files.assert_not_called()

    def test_stix2_cli_connection_flags_beat_the_environment_variables(self):
        pymisp, instance, files = self._dispatch_stix_to_misp_with_environment(
            {
                'MISP_URL': 'https://environment.example',
                'MISP_API_KEY': 'environment'
            },
            url='https://flag.example', api_key='flag'
        )
        pymisp.assert_called_once_with('https://flag.example', 'flag', True)
        instance.assert_called_once()
        files.assert_not_called()

    def test_stix2_cli_connection_flags_alone_still_reach_the_instance(self):
        pymisp, instance, files = self._dispatch_stix_to_misp_with_environment(
            {}, url='https://flag.example', api_key='flag'
        )
        pymisp.assert_called_once_with('https://flag.example', 'flag', True)
        instance.assert_called_once()
        files.assert_not_called()

    def test_stix2_cli_environment_variables_beat_the_config_file(self):
        # same precedence as the flags they stand in for: explicit flag,
        # then environment, then `--config` - the config file is not even
        # opened when the environment names the connection.
        from pathlib import Path
        pymisp, instance, files = self._dispatch_stix_to_misp_with_environment(
            {
                'MISP_URL': 'https://environment.example',
                'MISP_API_KEY': 'environment'
            },
            config=Path('does-not-exist.json')
        )
        pymisp.assert_called_once_with(
            'https://environment.example', 'environment', True
        )
        instance.assert_called_once()
        files.assert_not_called()

    def test_stix2_cli_empty_environment_variables_count_as_unset(self):
        pymisp, _, files = self._dispatch_stix_to_misp_with_environment(
            {'MISP_URL': '', 'MISP_API_KEY': ''}
        )
        pymisp.assert_not_called()
        files.assert_called_once()

    def test_stix2_cli_config_file_route_untouched_without_environment(self):
        import json
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            config = Path(tmp) / 'config.json'
            config.write_text(
                json.dumps({
                    'url': 'https://config.example',
                    'api_key': 'config', 'verify_cert': True
                }),
                encoding='utf-8'
            )
            pymisp, instance, files = (
                self._dispatch_stix_to_misp_with_environment({}, config=config)
            )
        pymisp.assert_called_once_with('https://config.example', 'config', True)
        instance.assert_called_once()
        files.assert_not_called()

    def test_stix21_repeated_errors_are_summarised_with_their_count(self):
        # deduplicating on the message alone made a bundle dropping a dozen
        # objects read exactly like one dropping a single object: most error
        # messages carry no object id, so how many times each happened is the
        # only volume signal left in the default report.
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_attributes()
        errors = self._import_bundle_with_unloadable_objects(
            bundle, count=12, distinct_types=False
        )['errors'][bundle.id]
        self.assertTrue(all('(12 times)' in error for error in errors))

    def test_stix21_content_without_objects_produces_a_meaningful_error(self):
        # the fallback loading path read `stix_content['objects']` unguarded -
        # a document without an `objects` property surfaced as the bare
        # string `'objects'`, indistinguishable from a STIX field problem.
        from misp_stix_converter import STIXLoadingError
        from misp_stix_converter.tools import load_stix2_content
        with self.assertRaises(STIXLoadingError) as context:
            load_stix2_content('{"foo": "bar"}')
        self.assertIn("no 'objects' property", str(context.exception))

    def test_stix21_fallback_object_without_id_is_located_in_the_error(self):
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
                    'objects': [
                        {
                            'type': 'identity',
                            'spec_version': '2.1',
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

    def test_stix21_repeated_loads_share_no_invalid_objects_state(self):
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
                    'objects': [
                        {
                            'type': 'identity',
                            'spec_version': '2.1',
                            'id': 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f',
                            'created': '2020-10-25T16:22:00.000Z',
                            'modified': '2020-10-25T16:22:00.000Z',
                            'name': 'CIRCL',
                            'identity_class': 'organization'
                        },
                        {
                            'type': 'indicator',
                            'spec_version': '2.1',
                            'id': indicator_id,
                            'created': '2020-10-25T16:22:00.000Z',
                            'modified': '2020-10-25T16:22:00.000Z',
                            'pattern': 'NOT A VALID PATTERN',
                            'pattern_type': 'stix',
                            'valid_from': '2020-10-25T16:22:00.000Z'
                        }
                    ]
                }
            ) for indicator_id, bundle_id in bundles.items()
        )
        self.parser.load_stix_bundle(second)
        self.assertIn(second_id, self.parser.invalid_objects)
        self.assertNotIn(first_id, self.parser.invalid_objects)

    def test_stix21_indicator_references_do_not_leak_between_bundles(self):
        # `_set_indicator_references` returned early, without resetting
        # `_indicator_references`, whenever a bundle held no indicator to
        # correlate - and `_reset_bundle_state` never cleared it either. A
        # bundle carrying only observables then inherited the previous
        # bundle's indicator mapping on a reused parser.
        from misp_stix_converter.tools import load_stix2_content
        identity = {
            'type': 'identity',
            'spec_version': '2.1',
            'id': 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f',
            'created': '2020-10-25T16:22:00.000Z',
            'modified': '2020-10-25T16:22:00.000Z',
            'name': 'CIRCL',
            'identity_class': 'organization'
        }
        with_indicator = load_stix2_content(
            {
                'type': 'bundle',
                'id': 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
                'objects': [
                    identity,
                    {
                        'type': 'indicator',
                        'spec_version': '2.1',
                        'id': (
                            'indicator--10440d97-42bb-4b17-'
                            'a439-9dd5e17dd93e'
                        ),
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'pattern': "[ipv4-addr:value = '194.78.89.250']",
                        'pattern_type': 'stix',
                        'valid_from': '2020-10-25T16:22:00.000Z'
                    },
                    {
                        'type': 'ipv4-addr',
                        'spec_version': '2.1',
                        'id': (
                            'ipv4-addr--b6f1a83b-6d92-40dc-'
                            '83b3-e575a04a5c29'
                        ),
                        'value': '194.78.89.250'
                    }
                ]
            }
        )
        observable_only = load_stix2_content(
            {
                'type': 'bundle',
                'id': 'bundle--6a99f66a-8d92-4653-a481-b7cbeef97e95',
                'objects': [
                    identity,
                    {
                        'type': 'ipv4-addr',
                        'spec_version': '2.1',
                        'id': (
                            'ipv4-addr--f6d18c96-6d1e-4c7c-'
                            '9c56-27c9a6f4c2a1'
                        ),
                        'value': '8.8.8.8'
                    }
                ]
            }
        )
        self.parser.load_stix_bundle(with_indicator)
        self.assertTrue(self.parser.indicator_references)
        self.parser.load_stix_bundle(observable_only)
        self.assertEqual(self.parser.indicator_references, {})

    def test_stix21_parser_inherits_the_invalid_objects_from_the_loader(self):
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
            'objects': [
                {
                    'type': 'identity',
                    'spec_version': '2.1',
                    'id': 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f',
                    'created': '2020-10-25T16:22:00.000Z',
                    'modified': '2020-10-25T16:22:00.000Z',
                    'name': 'CIRCL',
                    'identity_class': 'organization'
                },
                {
                    'type': 'indicator',
                    'spec_version': '2.1',
                    'id': indicator_id,
                    'created': '2020-10-25T16:22:00.000Z',
                    'modified': '2020-10-25T16:22:00.000Z',
                    'pattern': 'NOT A VALID PATTERN',
                    'pattern_type': 'stix',
                    'valid_from': '2020-10-25T16:22:00.000Z'
                }
            ]
        }
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'invalid_indicator.stix21.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                json.dump(stix_content, f)
            bundle = load_stix2_file(filename)
        self.parser.load_stix_bundle(bundle)
        self.assertIn(indicator_id, self.parser.invalid_objects)

    def test_stix21_loading_does_not_mutate_the_caller_content(self):
        # recovering from a `spec_version` mismatch reassigned the property
        # on the dict the caller passed in - a surprising side effect for a
        # function named `load`.
        from copy import deepcopy
        from misp_stix_converter.tools import load_stix2_content
        stix_content = {
            'type': 'bundle',
            'id': 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
            'spec_version': '2.1',
            'objects': [
                {
                    'type': 'indicator',
                    'id': 'indicator--10440d97-42bb-4b17-a439-9dd5e17dd93e',
                    'created': '2020-10-25T16:22:00.000Z',
                    'modified': '2020-10-25T16:22:00.000Z',
                    'labels': ['malicious-activity'],
                    'pattern': 'NOT A VALID PATTERN',
                    'valid_from': '2020-10-25T16:22:00.000Z'
                }
            ]
        }
        original = deepcopy(stix_content)
        load_stix2_content(stix_content)
        self.assertEqual(stix_content, original)

    def test_stix21_oversized_file_is_refused_before_it_is_parsed(self):
        # Nothing checked an input size: a document was materialised in full -
        # at 2 to 7 times its size in memory - and only then looked at, so an
        # oversized document cost the conversion host the whole parse.
        from misp_stix_converter import STIXInputSizeError
        from misp_stix_converter.tools import load_stix2_file
        from misp_stix_converter.tools import stix2_loading_helpers
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_attributes()
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'oversized.stix21.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                f.write(bundle.serialize())
            with patch.object(stix2_loading_helpers.json, 'load') as json_load:
                with self.assertRaises(STIXInputSizeError) as context:
                    load_stix2_file(filename, max_size=64)
        json_load.assert_not_called()
        self.assertIn('64 bytes', str(context.exception))

    def test_stix21_oversized_content_is_refused_before_it_is_parsed(self):
        # The in-memory path is the one MISP core and the other library
        # consumers reach, so the limit cannot live on the file path alone.
        from misp_stix_converter import STIXInputSizeError
        from misp_stix_converter.tools import load_stix2_content
        from misp_stix_converter.tools import stix2_loading_helpers
        from unittest.mock import patch
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_attributes()
        with patch.object(stix2_loading_helpers.json, 'loads') as json_loads:
            with self.assertRaises(STIXInputSizeError) as context:
                load_stix2_content(bundle.serialize(), max_size=64)
        json_loads.assert_not_called()
        self.assertIn('64 bytes', str(context.exception))

    def test_stix21_input_size_limit_is_raisable_and_can_be_turned_off(self):
        from misp_stix_converter.tools import load_stix2_content
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_attributes()
        content = bundle.serialize()
        for max_size in (len(content), 0):
            self.assertEqual(
                load_stix2_content(content, max_size=max_size).id, bundle.id
            )

    def test_stix21_input_size_limit_is_counted_in_bytes(self):
        # The limit is a size in bytes, so a document is measured in bytes:
        # counting the characters of a multibyte one accepted up to 4 times the
        # limit the caller set.
        from misp_stix_converter import STIXInputSizeError
        from misp_stix_converter.tools import load_stix2_content
        content = self._stix21_content_with_a_multibyte_name()
        self.assertGreater(len(content.encode('utf-8')), len(content))
        with self.assertRaises(STIXInputSizeError):
            load_stix2_content(content, max_size=len(content))
        self.assertEqual(
            load_stix2_content(
                content, max_size=len(content.encode('utf-8'))
            ).id,
            'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda'
        )

    def _stix21_content_with_a_multibyte_name(self) -> str:
        import json
        return json.dumps(
            {
                'type': 'bundle',
                'id': 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
                'objects': [
                    {
                        'type': 'identity',
                        'spec_version': '2.1',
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

    def test_stix21_default_input_size_limit_is_the_documented_one(self):
        # The documented default is what a caller setting no limit of its own
        # gets - the value the README names.
        from misp_stix_converter import STIXInputSizeError
        from misp_stix_converter.tools import input_limits, load_stix2_content
        from unittest.mock import patch
        self.assertEqual(input_limits._MAX_INPUT_SIZE, 100 * 1024 * 1024)
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_attributes()
        with patch.object(input_limits, '_MAX_INPUT_SIZE', 64):
            with self.assertRaises(STIXInputSizeError):
                load_stix2_content(bundle.serialize())

    def test_stix21_parser_honours_the_input_size_limit(self):
        # MISP core converts through the parser rather than through the entry
        # functions, so the limit has to be reachable there too.
        from misp_stix_converter import STIXInputSizeError
        from pathlib import Path
        from tempfile import TemporaryDirectory
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_attributes()
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'oversized.stix21.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                f.write(bundle.serialize())
            with self.assertRaises(STIXInputSizeError) as context:
                self.parser.parse_stix_content(filename, max_size=64)
        self.assertIn('64 bytes', str(context.exception))

    def test_stix21_entry_point_reduces_the_input_path(self):
        self._check_input_path_reduction(
            TestExternalSTIX21Bundles.get_bundle_with_domain_attributes()
        )

    def test_stix21_entry_point_reports_the_input_size_limit(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_attributes()
        results = self._import_bundle_with_size_limit(bundle, 64)
        self.assertIn('errors', results)
        self.assertTrue(
            any('64 bytes' in error for error in results['errors'])
        )

    def test_stix21_content_is_deserialised_exactly_once(self):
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
                'objects': [
                    {
                        'type': 'indicator',
                        'spec_version': '2.1',
                        'id': 'indicator--10440d97-42bb-4b17-a439'
                              '-9dd5e17dd93e',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'pattern': 'NOT A VALID PATTERN',
                        'pattern_type': 'stix',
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

    def _load_stix21_content_with_invalid_markings(self, *markings):
        from misp_stix_converter.tools import load_stix2_content
        return load_stix2_content(
            {
                'type': 'bundle',
                'id': 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
                'objects': [
                    {
                        'type': 'identity', 'spec_version': '2.1',
                        'id': 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'CIRCL',
                        'identity_class': 'organization'
                    },
                    {
                        'type': 'grouping', 'spec_version': '2.1',
                        'id': 'grouping--a6ef17d6-91cb-4a05-b10b-2f045daf874c',
                        'created_by_ref': 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'MISP-STIX-Converter test event',
                        'context': 'suspicious-activity',
                        'object_refs': [
                            'indicator--10440d97-42bb-4b17-a439-9dd5e17dd93e'
                        ]
                    },
                    {
                        'type': 'indicator', 'spec_version': '2.1',
                        'id': 'indicator--10440d97-42bb-4b17-a439-9dd5e17dd93e',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'pattern': "[domain-name:value = 'circl.lu']",
                        'pattern_type': 'stix',
                        'valid_from': '2020-10-25T16:22:00.000Z',
                        'object_marking_refs': [markings[0]['id']]
                    },
                    *markings
                ]
            }
        )

    def test_stix21_duplicate_invalid_marking_definitions_are_reported(self):
        # A Marking Definition is the one invalid object applied rather than
        # reported as a loading error: with 2 of them under one id, the last
        # one wins and the data ends up governed by a marking the sender may
        # never have sent.
        marking_id = 'marking-definition--11111111-1111-4111-8111-111111111111'
        bundle = self._load_stix21_content_with_invalid_markings(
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
        self.assertEqual([tag.name for tag in attribute.tags], ['tlp:red'])
        # recovered and applied where it is referenced: nothing for the
        # end-of-parse sweep to add
        self._check_unreferenced_invalid_object_error_absence(
            self.parser.errors
        )

    def test_stix21_marking_definition_cannot_write_a_second_tag(self):
        self._check_marking_definition_tag_grammar(
            self._load_stix21_content_with_invalid_markings(
                *self._invalid_tlp_markings(
                    'marking-definition--11111111-1111-4111-8111-111111111111',
                    self._MARKING_WRITING_A_SECOND_TAG
                )
            )
        )

    def test_stix21_unapplied_invalid_marking_definitions_are_not_reported(self):
        # A marking too broken to read governs nothing: loading it raises,
        # the object referring to it is reported as an error and lands with
        # no marking, and a duplicate that changed no marking has no stake to
        # warn about.
        marking_id = 'marking-definition--11111111-1111-4111-8111-111111111111'
        bundle = self._load_stix21_content_with_invalid_markings(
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

    def test_stix21_distinct_invalid_marking_definitions_are_not_reported(self):
        # Invalid markings the bundle keeps apart shadow nothing: both are
        # recovered, and each governs what refers to it.
        markings = self._invalid_tlp_markings(
            'marking-definition--11111111-1111-4111-8111-111111111111', 'white'
        ) + self._invalid_tlp_markings(
            'marking-definition--22222222-2222-4222-8222-222222222222', 'red'
        )
        bundle = self._load_stix21_content_with_invalid_markings(*markings)
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(len(self.parser.invalid_objects), 2)
        self._check_duplicate_invalid_marking_warning_absence(
            self.parser.warnings
        )
        attribute = self.parser.misp_event.attributes[0]
        self.assertEqual([tag.name for tag in attribute.tags], ['tlp:white'])

    def test_stix21_duplicate_invalid_objects_are_reported_by_type(self):
        # Any other invalid object is fetched, dropped and named by the error
        # its reference produces: 1 id, 1 reference, 1 error, duplicate or
        # not - nothing a second warning would add.
        from misp_stix_converter.tools import load_stix2_content
        indicator_id = 'indicator--10440d97-42bb-4b17-a439-9dd5e17dd93e'
        bundle = load_stix2_content(
            {
                'type': 'bundle',
                'id': 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
                'objects': [
                    {
                        'type': 'identity', 'spec_version': '2.1',
                        'id': 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'CIRCL',
                        'identity_class': 'organization'
                    },
                    {
                        'type': 'grouping', 'spec_version': '2.1',
                        'id': 'grouping--a6ef17d6-91cb-4a05-b10b-2f045daf874c',
                        'created_by_ref': 'identity--55f6ea5e-2c60-40e5-964f-47a8950d210f',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'MISP-STIX-Converter test event',
                        'context': 'suspicious-activity',
                        'object_refs': [
                            'indicator--91ae0a21-4b7c-4c1d-9d18-b8b4e2f4a1e2',
                            indicator_id
                        ]
                    },
                    {
                        'type': 'indicator', 'spec_version': '2.1',
                        'id': 'indicator--91ae0a21-4b7c-4c1d-9d18-b8b4e2f4a1e2',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'pattern': "[domain-name:value = 'circl.lu']",
                        'pattern_type': 'stix',
                        'valid_from': '2020-10-25T16:22:00.000Z'
                    },
                    *(
                        {
                            'type': 'indicator', 'spec_version': '2.1',
                            'id': indicator_id,
                            'created': '2020-10-25T16:22:00.000Z',
                            'modified': '2020-10-25T16:22:00.000Z',
                            'pattern': pattern, 'pattern_type': 'stix',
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

    def test_stix21_dangling_object_refs_are_reported(self):
        # A Grouping referencing an object the bundle does not carry produces
        # an event missing it. Only the SDO references used to say so: the
        # observable and Marking Definition ones took their own path out.
        dangling_refs = (
            'domain-name--11111111-1111-4111-8111-111111111111',
            'indicator--22222222-2222-4222-8222-222222222222',
            'marking-definition--33333333-3333-4333-8333-333333333333'
        )
        bundle = self._load_stix21_content_with_object_refs(*dangling_refs)
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        for object_ref in dangling_refs:
            self._check_dangling_object_ref_error(
                object_ref, self.parser.errors
            )
        # what the bundle does carry is converted all the same
        self.assertEqual(len(self.parser.misp_event.attributes), 2)

    def test_stix21_resolved_object_refs_are_not_reported(self):
        # An observable object a Grouping lists next to the Observed Data
        # consuming it is converted with its parent: the reference resolves,
        # and has nothing to report.
        bundle = self._load_stix21_content_with_object_refs()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self._check_dangling_object_ref_error_absence(self.parser.errors)
        self.assertEqual(len(self.parser.misp_event.attributes), 2)

    def test_stix21_dangling_observable_ref_without_observable_objects(self):
        # The observable objects are only mapped once one is loaded, so a
        # bundle carrying none used to make the lookup an `AttributeError`
        # escaping `parse_stix_bundle` uncaught.
        object_ref = 'domain-name--11111111-1111-4111-8111-111111111111'
        bundle = self._load_stix21_content_with_object_refs(
            object_ref, observables=False
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self._check_dangling_object_ref_error(object_ref, self.parser.errors)
        self.assertEqual(len(self.parser.misp_event.attributes), 1)

    def test_stix21_identities_authoring_only_definitions_convert_to_nothing(self):
        # The identities authoring nothing but the extension definitions a
        # collection with no Report carries - the MISP Project identity of
        # the MISP Extensions, a third party's - are no organisation of the
        # content, and the content's creator stays the producer
        bundle = TestExternalSTIX21Bundles.get_bundle_with_extension_definitions()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self.assertEqual(event.objects, [])
        self.assertEqual(
            sorted(attribute.value for attribute in event.attributes),
            ['185.194.93.14', '2001:4860:4860::8888', '8.8.8.8']
        )
        self.assertEqual(
            [tag.name for tag in event.tags],
            ['misp-galaxy:producer="MISP-Project"']
        )
        self.assertEqual(dict(self.parser.errors), {})

    def test_stix21_misp_property_extension_is_ignored(self):
        # The External parser reads the standard properties alone: the MISP
        # property extension changes nothing, as `x_misp_*` properties do not
        from stix2.parsing import dict_to_stix2
        from misp_stix_converter import ExternalSTIX2toMISPParser
        content = json.loads(
            TestExternalSTIX21Bundles.get_bundle_with_extension_definitions().serialize()
        )

        def convert(content):
            parser = ExternalSTIX2toMISPParser()
            parser.load_stix_bundle(dict_to_stix2(content, allow_custom=True))
            parser.parse_stix_bundle()
            self.assertEqual(dict(parser.errors), {})
            self.assertEqual(dict(parser.warnings), {})
            return json.loads(parser.misp_event.to_json())

        without_extension = deepcopy(content)
        for stix_object in without_extension['objects']:
            stix_object.pop('extensions', None)
        event = convert(content)
        self.assertEqual(event, convert(without_extension))
        self.assertIn(
            '8.8.8.8', [attribute['value'] for attribute in event['Attribute']]
        )

    def test_stix21_misp_types_are_reported_as_the_custom_types(self):
        # The External parser loads no MISP custom type, in either syntax:
        # a `misp-*` type is reported as the `x-misp-*` type standing for
        # the same MISP record is
        bundle = TestExternalSTIX21Bundles.get_bundle_with_misp_types()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self.assertEqual(
            (event.attributes, event.objects, event.galaxies), ([], [], [])
        )
        errors = self._reported_messages(self.parser.errors)
        for misp_type in ('misp-attribute', 'misp-object', 'misp-galaxy-cluster'):
            with self.subTest(misp_type=misp_type):
                custom_type = f'x-{misp_type}'
                own_errors = [
                    error for error in errors
                    if re.search(f'(?<!x-){misp_type}', error)
                ]
                self.assertIn(
                    f'Unable to load STIX object type: {misp_type}', own_errors
                )
                self.assertEqual(
                    own_errors,
                    [
                        error.replace(custom_type, misp_type)
                        for error in errors if custom_type in error
                    ]
                )

    def test_stix21_carried_marking_refs_are_not_reported(self):
        # A Marking Definition reference is dangling only when the bundle
        # carried no object under that id - whatever became of the object
        # afterwards. The 3 shapes that are carried: a marking too broken to
        # read, which its own loading error already names; an invalid one,
        # recovered and applied where it is referenced; and a TLP marking the
        # specification defines, which a bundle does not have to send.
        unreadable_id = 'marking-definition--55555555-5555-4555-8555-555555555555'
        invalid_id = 'marking-definition--66666666-6666-4666-8666-666666666666'
        bundle = self._load_stix21_content_with_object_refs(
            'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9',
            carried=(
                {
                    'type': 'marking-definition', 'spec_version': '2.1',
                    'id': unreadable_id,
                    'created': '2017-01-20T00:00:00.000Z',
                    'extensions': {
                        'extension-definition--99999999-9999-4999-8999-999999999999': {
                            'extension_type': 'property-extension'
                        }
                    }
                },
                *self._invalid_tlp_markings(invalid_id, 'white')
            )
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(list(self.parser.invalid_objects), [invalid_id])
        self._check_dangling_object_ref_error_absence(self.parser.errors)
        # the marking that could not be read is named by the loader instead
        self.assertIn(
            unreadable_id, '\n'.join(self._reported_messages(self.parser.errors))
        )
        # listed by the Grouping but referenced by no field, the invalid
        # marking is never recovered: the end-of-parse sweep names it
        self._check_unreferenced_invalid_object_error(
            invalid_id, self.parser.errors
        )

    def test_stix21_unreferenced_invalid_objects_are_reported(self):
        # An object the library refused to load used to be reported only when
        # a reference asked for it: one nothing references converted without
        # a signal, indistinguishable from a document that never carried it.
        indicator_id = 'indicator--44444444-4444-4444-8444-444444444444'
        marking_id = 'marking-definition--55555555-5555-4555-8555-555555555555'
        bundle = self._load_stix21_content_with_object_refs(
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

    def test_stix21_referenced_invalid_objects_are_reported_once(self):
        # A reference to an invalid object already names it: the end-of-parse
        # sweep stays silent about a loss the reference surfaced.
        indicator_id = 'indicator--44444444-4444-4444-8444-444444444444'
        bundle = self._load_stix21_content_with_object_refs(
            carried=(self._invalid_indicator(indicator_id),)
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self._check_dangling_object_ref_error(indicator_id, self.parser.errors)
        self._check_unreferenced_invalid_object_error_absence(
            self.parser.errors
        )

    def test_stix21_observed_data_referenced_invalid_objects_are_reported_once(self):
        # An observable object an Observed Data references takes its own
        # reporting path out - the missing observable error names the loss,
        # and the end-of-parse sweep has nothing to add.
        from misp_stix_converter.tools import load_stix2_content
        file_id = 'file--44444444-4444-4444-8444-444444444444'
        bundle = load_stix2_content(
            {
                'type': 'bundle',
                'id': 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda',
                'objects': [
                    {
                        'type': 'observed-data', 'spec_version': '2.1',
                        'id': 'observed-data--a12c56ba-5c07-4e0a-90c9-1a1cd7c1e0a4',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'first_observed': '2020-10-25T16:22:00Z',
                        'last_observed': '2020-10-25T16:22:00Z',
                        'number_observed': 1,
                        'object_refs': [file_id]
                    },
                    # a File with no property at all fails `stix2` validation
                    {'type': 'file', 'spec_version': '2.1', 'id': file_id}
                ]
            }
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        missing_errors = self._reports_matching(
            self.parser.errors, f'Missing observable object with id {file_id}'
        )
        self.assertEqual(len(missing_errors), 1)
        self._check_unreferenced_invalid_object_error_absence(
            self.parser.errors
        )

    def test_stix21_reused_parser_reports_only_the_current_documents_losses(self):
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

    def test_stix21_prepopulated_invalid_objects_are_not_re_reported(self):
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

    def test_stix21_unreferenced_invalid_object_loss_lands_in_the_result_dict(self):
        # a bundle whose only object fails `stix2`
        # validation converted with `{"success": 1}` and no `errors`, in
        # quiet and debug mode alike - the result dict now carries the loss
        # without `debug`.
        from misp_stix_converter import stix_2_to_misp
        from pathlib import Path
        from tempfile import TemporaryDirectory
        import json
        indicator_id = 'indicator--44444444-4444-4444-8444-444444444444'
        bundle_id = 'bundle--28b47d33-6a17-4de2-8f4b-d3d1091f7bda'
        stix_content = {
            'type': 'bundle', 'id': bundle_id,
            'objects': [self._invalid_indicator(indicator_id)]
        }
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'unreferenced_invalid.stix21.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                json.dump(stix_content, f)
            results = stix_2_to_misp(filename, output_dir=Path(tmp_dir))
        self.assertEqual(results['success'], 1)
        self.assertIn(
            indicator_id, '\n'.join(results['errors'][bundle_id])
        )

    def test_stix21_classification_forced_internal_warns_on_mismatch(self):
        from misp_stix_converter import stix_2_to_misp
        from pathlib import Path
        from tempfile import TemporaryDirectory
        bundle = TestExternalSTIX21Bundles.get_bundle_with_campaign_galaxy()
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'external.stix21.json'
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

    def test_stix21_record_classification_on_external_content(self):
        self._check_record_classification_on_external_content(
            TestExternalSTIX21Bundles.get_bundle_with_domain_attributes()
        )

    def test_stix21_bundle_with_metacharacters_in_acs_marking(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_metacharacters_in_acs_marking()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        # A marking field is written into a taxonomy tag of the library's own:
        # what it carries is one entry of it, whatever the field asks for.
        tags = {tag.name for tag in event.tags}
        self.assertIn(
            f'acs-marking:classification="{SANITISED_TAG_VALUE}"', tags
        )
        self.assertNotIn(
            f'acs-marking:classification="{SMUGGLING_TAG_VALUE}"', tags
        )

    def test_stix21_bundle_with_acs_marking(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_acs_marking()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, ip_address, marking1, marking2 = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(event.galaxies), 1)
        event_galaxy = event.galaxies[0]
        self._check_shipped_galaxy(event_galaxy, 'stix-acs-marking')
        self.assertEqual(len(event_galaxy.clusters), 2)
        cluster1, cluster2 = event_galaxy.clusters
        # One galaxy holds the ACS markings of every STIX version, so each
        # cluster keeps the version of its marking definition
        for cluster in event_galaxy.clusters:
            self.assertEqual(cluster.type, 'stix-acs-marking')
            self.assertEqual(cluster.meta['spec_version'], '2.1')
            cluster_fields = cluster.to_dict()
            self.assertNotIn('version', cluster_fields)
            self.assertNotIn('collection_uuid', cluster_fields)
        definition1 = marking1.extensions[_ACS_EXTENSION_ID]
        self.assertEqual(cluster1.value, definition1['name'])
        self._check_acs_marking_features(cluster1.meta, definition1)
        definition2 = marking2.extensions[_ACS_EXTENSION_ID]
        self.assertEqual(cluster2.value, definition2['name'])
        self._check_acs_marking_features(cluster2.meta, definition2)
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.type, 'ip-dst')
        self.assertEqual(attribute.uuid, ip_address.id.split('--')[1])
        self.assertEqual(attribute.value, ip_address.value)

    def test_stix21_bundle_with_tlp_1_0_markings(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_tlp_1_0_markings()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self._check_tlp_marking_tags(event.attributes, TLP_1_0_EXPECTED_TAGS)

    def test_stix21_bundle_with_tlp_2_0_markings(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_tlp_2_0_markings()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self._check_tlp_marking_tags(event.attributes, TLP_2_0_EXPECTED_TAGS)

    def test_stix21_bundle_with_analyst_data(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_analyst_data()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, attr_indicator, attr_opinion, _, ip_address, attr_note,
         obj_indicator, obj_opinion, obj_note, grouping_note) = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        attribute1, attribute2 = event.attributes
        self.assertEqual(attribute1.uuid, attr_indicator.id.split('--')[1])
        self._check_misp_opinion(attribute1.opinions[0], attr_opinion)
        self.assertEqual(attribute2.uuid, ip_address.id.split('--')[1])
        self._check_misp_note(attribute2.notes[0], attr_note)
        file_object = event.objects[0]
        self.assertEqual(file_object.uuid, obj_indicator.id.split('--')[1])
        self._check_misp_note(file_object.notes[0], obj_note)
        self._check_misp_opinion(file_object.opinions[0], obj_opinion)
        self._check_misp_note(event.notes[0], grouping_note)

    def test_stix21_bundle_with_analyst_note_and_opinion_sharing_a_uuid(self):
        # MISP keeps notes and opinions in tables of their own, so a Note and
        # an Opinion sharing a uuid part cost nothing: both keep it, and
        # nothing is a collision to report.
        bundle = TestExternalSTIX21Bundles.get_bundle_with_analyst_note_and_opinion_sharing_a_uuid()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        *_, opinion, _, _, note = bundle.objects
        attribute1, attribute2 = event.attributes
        self._check_misp_opinion(attribute1.opinions[0], opinion)
        self._check_misp_note(attribute2.notes[0], note)
        self.assertEqual(attribute1.opinions[0].uuid, attribute2.notes[0].uuid)
        self._check_uuid_collision_warning_absence(self.parser.warnings)

    def test_stix21_bundle_with_analyst_note_on_several_objects(self):
        # A Note referencing 2 objects becomes one MISP note per object, each
        # deriving its uuid from the object it lands on: 2 notes, 2 uuids,
        # nothing to report.
        bundle = TestExternalSTIX21Bundles.get_bundle_with_analyst_note_on_several_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        note = bundle.objects[-1]
        self.assertEqual(len(event.attributes), 2)
        for attribute in event.attributes:
            misp_note = attribute.notes[0]
            self.assertEqual(misp_note.note, note.content)
            self.assertEqual(
                misp_note.uuid,
                str(uuid5(UUIDv4, f'{note.id} - {attribute.uuid}'))
            )
        self.assertEqual(
            len({attribute.notes[0].uuid for attribute in event.attributes}), 2
        )
        self._check_uuid_collision_warning_absence(self.parser.warnings)

    def test_stix21_bundle_with_event_title_and_producer(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_without_grouping()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(
            title='Malicious IP addresses report',
            producer='MISP Project'
        )
        event = self.parser.misp_event
        self.assertEqual(event.info, f'{self.parser.event_title}')
        self.assertEqual(
            event.tags[0]['name'],
            f'misp-galaxy:producer="{self.parser.producer}"'
        )

    def test_stix21_bundle_with_metacharacters_in_identity_name(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_metacharacters_in_identity_name()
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

    def test_stix21_bundle_with_metacharacters_in_the_only_creator_name(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_metacharacters_in_the_only_creator_name()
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

    def test_stix21_bundle_with_metacharacters_in_producer_parameter(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_without_grouping()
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

    def test_stix21_bundle_with_unusable_producer_parameter(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_without_grouping()
        self.parser.load_stix_bundle(bundle)
        producer = '" "'
        self.parser.parse_stix_bundle(producer=producer)
        # Nothing a tag value can be made of: the event carries no producer
        # tag at all, rather than an empty one - and never the provenance the
        # bundle claims instead of the one the parameter asked for.
        self.assertEqual(self.parser.misp_event.tags, [])
        self._check_unusable_producer_warning(producer, self.parser.warnings)

    def test_stix21_bundle_with_colliding_record_uuids(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_colliding_record_uuids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator, _, observable = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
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
            record_uuid, (indicator.id, observable.id), self.parser.warnings
        )

    def test_stix21_bundle_with_colliding_non_rfc_record_uuids(self):
        # Both records carry the v5 replacement the sanitation registered, so
        # the warning names that uuid rather than the one the STIX ids share.
        bundle = TestExternalSTIX21Bundles.get_bundle_with_colliding_non_rfc_record_uuids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, _, indicator, _, observable = bundle.objects
        indicated, observed = event.attributes
        self.assertEqual(indicated.uuid, observed.uuid)
        self.assertNotEqual(str(indicated.uuid), indicator.id.split('--')[1])
        self._check_uuid_collision_warning(
            str(indicated.uuid), (indicator.id, observable.id),
            self.parser.warnings
        )

    def test_stix21_bundle_with_colliding_uuids_on_matching_values(self):
        # The Indicator and the Observable describe the same value, so the
        # linking merges them into one attribute: one record, one uuid.
        bundle = TestExternalSTIX21Bundles.get_bundle_with_colliding_uuids_on_matching_values()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self.assertEqual(len(event.attributes), 1)
        self.assertEqual(event.attributes[0].value, 'same.example.com')
        self._check_uuid_collision_warning_absence(self.parser.warnings)

    def test_stix21_bundle_with_observable_sharing_its_observed_data_uuid(self):
        # MISP's own export gives an Observable the uuid of the Observed Data
        # holding it - 21 times in `test_misp_events.stix21.json`. Only the
        # Observable becomes a record, so nothing collides.
        bundle = TestExternalSTIX21Bundles.get_bundle_with_observable_sharing_its_observed_data_uuid()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.value, 'circl.lu')
        self.assertEqual(attribute.uuid, bundle.objects[3].id.split('--')[1])
        self._check_uuid_collision_warning_absence(self.parser.warnings)

    def test_stix21_bundle_with_indicator_and_observable_uuids(self):
        # The Observable carries an id of its own, so the attribute it becomes
        # takes that uuid instead of the Observed Data's: nothing collides.
        bundle = TestExternalSTIX21Bundles.get_bundle_with_indicator_and_observable_uuids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, _, indicator, _, observable = bundle.objects
        indicated, observed = event.attributes
        self.assertEqual(indicated.uuid, indicator.id.split('--')[1])
        self.assertEqual(observed.uuid, observable.id.split('--')[1])
        self._check_uuid_collision_warning_absence(self.parser.warnings)

    def test_stix21_bundle_with_vulnerability_sharing_an_indicator_uuid(self):
        # The Vulnerability becomes a Galaxy Cluster, a namespace of its own:
        # the attribute is the only record claiming the shared uuid part.
        bundle = TestExternalSTIX21Bundles.get_bundle_with_vulnerability_sharing_an_indicator_uuid()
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

    def test_stix21_bundle_with_colliding_galaxy_cluster_uuids(self):
        # The cluster uuid derivation never includes the STIX object's type,
        # so a Malware and a Threat Actor sharing a uuid part yield 2 Galaxy
        # Clusters carrying one uuid: both stay, the collision is reported.
        bundle = TestExternalSTIX21Bundles.get_bundle_with_colliding_galaxy_cluster_uuids()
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

    def test_stix21_bundle_with_duplicate_object_ids(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_duplicate_object_ids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, shadowed, indicator = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        # Last occurrence wins: the first Indicator sharing the id is gone.
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.value, '223.166.0.0/15')
        self._check_duplicate_object_id_warning(
            shadowed.id, self.parser.warnings
        )

    def test_stix21_duplicate_object_ids_reported_in_result(self):
        from misp_stix_converter import stix_2_to_misp
        from pathlib import Path
        from tempfile import TemporaryDirectory
        bundle = TestExternalSTIX21Bundles.get_bundle_with_duplicate_object_ids()
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'duplicate_ids.stix21.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                f.write(bundle.serialize())
            results = stix_2_to_misp(filename, output_dir=Path(tmp_dir))
        self.assertEqual(results['success'], 1)
        shadowed = bundle.objects[2]
        self._check_duplicate_object_id_warning(
            shadowed.id, results['warnings']
        )

    def test_stix21_diagnostics_name_the_duplicate_object_id(self):
        # What an in-memory consumer reads: the warning the entry result
        # carries, under the bundle id, plus the totals taken before any cap -
        # distinct warnings, error occurrences - always present.
        bundle = TestExternalSTIX21Bundles.get_bundle_with_duplicate_object_ids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        diagnostics = self.parser.diagnostics()
        self.assertEqual(list(diagnostics['warnings']), [bundle.id])
        self._check_duplicate_object_id_warning(
            bundle.objects[2].id, diagnostics['warnings']
        )
        self.assertEqual(diagnostics['errors'], {})
        self.assertEqual(diagnostics['counts'], {'warnings': 1, 'errors': 0})

    def test_stix21_diagnostics_of_a_clean_bundle(self):
        # A consumer storing the Diagnostics verbatim reads the same three
        # keys whatever happened: empty buckets and zero totals, never a
        # missing key, for a bundle that recorded nothing.
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(
            self.parser.diagnostics(),
            {
                'warnings': {}, 'errors': {},
                'counts': {'warnings': 0, 'errors': 0}
            }
        )

    def test_stix21_bundle_with_grouping_description(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_grouping_description()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(event.attributes[0].uuid, indicator.id.split('--')[1])
        event_report = event.event_reports[0]
        self.assertEqual(
            event_report.uuid, uuid5(UUIDv4, f'description - {grouping.id}')
        )
        self.assertEqual(event_report.content, grouping.description)
        self.assertEqual(event_report.name, 'STIX 2.1 grouping description')
        self.assertEqual(event_report.timestamp, grouping.modified)

    def test_stix21_bundle_with_unreferenced_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_unreferenced_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, indicator1, grouping, indicator2, ip1, ip2, ip3, malware1,
         malware2, marking1, marking2, _) = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(event.attributes), 5)
        attribute1, attribute2, *attributes = event.attributes
        self._assert_multiple_equal(attribute1.type, attribute2.type, 'ip-dst')
        self.assertEqual(attribute1.uuid, indicator2.id.split('--')[1])
        self.assertEqual(attribute1.value, indicator2.pattern.split(' = ')[1].strip("']"))
        self.assertEqual(len(attribute1.galaxies), 2)
        extension_definition = marking1.extensions[_ACS_EXTENSION_ID]
        names = ('STIX ACS Marking', 'STIX Malware')
        for galaxy, name, stix_object in zip(attribute1.galaxies, names, (extension_definition, malware2)):
            self.assertEqual(galaxy.name, name)
            self.assertEqual(galaxy.clusters[0].value, stix_object['name'])
        self.assertEqual(len(attribute1.tags), 5)
        attribute_tags = tuple(tag.name for tag in attribute1.tags)
        for access_privilege in extension_definition['access_privilege']:
            tag = f'acs-marking:privilege_action="{access_privilege["privilege_action"]}"'
            self.assertIn(tag, attribute_tags)
        control_set = extension_definition['control_set']
        self.assertIn(
            f'acs-marking:classification="{control_set["classification"]}"',
            attribute_tags
        )
        self.assertIn(
            f'acs-marking:formal_determination="{control_set["formal_determination"][0]}"',
            attribute_tags
        )
        for attribute, indicator in zip((attribute1, attribute2), (indicator2, indicator1)):
            self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
            self.assertEqual(attribute.value, indicator.pattern.split(' = ')[1].strip("']"))
        for attribute, observable in zip(attributes, (ip1, ip3, ip2)):
            self.assertEqual(attribute.type, 'ip-dst')
            self.assertEqual(attribute.uuid, observable.id.split('--')[1])
            self.assertEqual(attribute.value, observable.value)
        extension_definition = marking2.extensions[_ACS_EXTENSION_ID]
        for galaxy, name, stix_object in zip(event.galaxies, names, (extension_definition, malware1)):
            self.assertEqual(galaxy.name, name)
            self.assertEqual(galaxy.clusters[0].value, stix_object['name'])
        event_tags = tuple(
            tag.name for tag in event.tags
            if tag.name != 'misp-galaxy:producer="MISP-Project"'
        )
        self.assertEqual(len(event_tags), 4)
        control_set = extension_definition['control_set']
        self.assertIn(
            f'acs-marking:classification="{control_set["classification"]}"',
            event_tags
        )
        for entity in control_set['entity']:
            self.assertIn(f'acs-marking:entity="{entity}"', event_tags)

    ############################################################################
    #                        MISP GALAXIES IMPORT TESTS                        #
    ############################################################################

    def test_stix21_bundle_with_attack_pattern_galaxy(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_attack_pattern_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, event_ap, indicator, attribute_ap, _ = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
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
        self.assertEqual(meta['synonyms'], event_ap.aliases)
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

    def test_stix21_bundle_with_campaign_galaxy(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_campaign_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, event_campaign, indicator, attribute_campaign, _ = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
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

    def test_stix21_bundle_with_course_of_action_galaxy(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_course_of_action_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, event_coa, indicator, attribute_coa, _ = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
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

    def test_stix21_bundle_with_intrusion_set_galaxy(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_intrusion_set_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, event_is, indicator, attribute_is, _ = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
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

    def test_stix21_bundle_with_location_galaxy(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_location_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, event_location, indicator, attribute_location, _ = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        country_meta = self._check_galaxy_features(
            event.galaxies, event_location
        )
        self.assertEqual(country_meta['country'], event_location.country)
        self.assertEqual(country_meta['region'], event_location.region)
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        region_meta = self._check_galaxy_features(
            attribute.galaxies, attribute_location
        )
        self.assertEqual(
            region_meta['administrative_area'],
            attribute_location.administrative_area
        )
        self.assertEqual(region_meta['country'], attribute_location.country)
        self._populate_external_galaxy_documentation(
            galaxy=event.galaxies[0], location=event_location
        )

    def test_stix21_bundle_with_malware_galaxy(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_malware_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, event_malware, indicator, attribute_malware, _ = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        meta = self._check_galaxy_features(event.galaxies, event_malware)
        self.assertEqual(meta['synonyms'], event_malware.aliases)
        self.assertEqual(
            meta['architecture_execution_envs'],
            event_malware.architecture_execution_envs
        )
        self.assertEqual(meta['capabilities'], event_malware.capabilities)
        self.assertEqual(
            meta['implementation_languages'],
            event_malware.implementation_languages
        )
        self.assertEqual(meta['is_family'], event_malware.is_family)
        self.assertEqual(meta['malware_types'], event_malware.malware_types)
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        meta = self._check_galaxy_features(attribute.galaxies, attribute_malware)
        self.assertEqual(meta['malware_types'], attribute_malware.malware_types)
        self._populate_external_galaxy_documentation(
            galaxy=event.galaxies[0], malware=event_malware
        )

    def test_stix21_bundle_with_metacharacters_in_galaxy_name_as_tags(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_metacharacters_in_galaxy_name()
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

    def test_stix21_bundle_with_nameless_location_galaxy(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_nameless_location_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, _, location = bundle.objects
        # A galaxy-mapped SDO without a name converts under the object id
        # fallback the cluster path defines, and no error is recorded.
        cluster = event.galaxies[0].clusters[0]
        self.assertEqual(cluster.value, location.id)
        self.assertFalse(self.parser.errors)

    def test_stix21_bundle_with_nameless_location_galaxy_as_tags(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_nameless_location_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(galaxies_as_tags=True)
        event = self.parser.misp_event
        _, _, location = bundle.objects
        # A galaxy-mapped SDO without a name is written into a tag under the
        # object id fallback - never dropped with a traceback as its record.
        self.assertIn(
            f'misp-galaxy:location="{location.id}"',
            {tag.name for tag in event.tags}
        )
        self.assertFalse(self.parser.errors)

    def test_stix21_bundle_with_threat_actor_galaxy(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, event_ta, indicator, attribute_ta, _ = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        meta = self._check_galaxy_features(event.galaxies, event_ta)
        self.assertEqual(meta['synonyms'], event_ta.aliases)
        self.assertEqual(meta['roles'], event_ta.roles)
        self.assertEqual(meta['resource_level'], event_ta.resource_level)
        self.assertEqual(meta['primary_motivation'], event_ta.primary_motivation)
        self.assertEqual(meta['threat_actor_types'], event_ta.threat_actor_types)
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        meta = self._check_galaxy_features(attribute.galaxies, attribute_ta)
        self.assertEqual(meta['synonyms'], attribute_ta.aliases)
        self.assertEqual(meta['roles'], attribute_ta.roles)
        self.assertEqual(meta['resource_level'], attribute_ta.resource_level)
        self.assertEqual(meta['primary_motivation'], attribute_ta.primary_motivation)
        self.assertEqual(meta['threat_actor_types'], attribute_ta.threat_actor_types)
        self._populate_external_galaxy_documentation(
            galaxy=event.galaxies[0], threat_actor=event_ta
        )

    def test_stix21_bundle_with_tool_galaxy(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_tool_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, event_tool, indicator, attribute_tool, _ = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        meta = self._check_galaxy_features(event.galaxies, event_tool)
        killchain = event_tool.kill_chain_phases[0]
        self.assertEqual(
            meta['kill_chain'],
            [f'{killchain.kill_chain_name}:{killchain.phase_name}']
        )
        self.assertEqual(meta['tool_types'], event_tool.tool_types)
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
        self.assertEqual(meta['tool_types'], attribute_tool.tool_types)
        self.assertEqual(meta['tool_version'], attribute_tool.tool_version)
        self._populate_external_galaxy_documentation(
            galaxy=event.galaxies[0], tool=event_tool
        )

    def test_stix21_bundle_with_vulnerability_galaxy(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_vulnerability_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, event_vuln, indicator, attribute_vuln, _ = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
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

    def _check_archive_file_object(self, misp_object, observed_data, observable_object):
        self.assertEqual(misp_object.name, 'file')
        self.assertEqual(misp_object.uuid, observable_object.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, observed_data.modified)
        comment = observable_object.extensions['archive-ext'].comment
        self.assertEqual(
            misp_object.comment,
            f'{comment} - Observed Data ID: {observed_data.id}'
        )
        self._check_archive_file_fields(misp_object, observable_object)

    def _check_artifact_object(self, misp_object, observed_data, artifact):
        self.assertEqual(misp_object.name, 'artifact')
        self._check_misp_object_fields(misp_object, observed_data, artifact.id)
        self._check_artifact_fields(misp_object, artifact)

    def _check_as_attribute(self, attribute, observed_data, autonomous_system):
        self._check_misp_object_fields(attribute, observed_data, autonomous_system.id)
        self.assertEqual(attribute.type, 'AS')
        self.assertEqual(attribute.value, f'AS{autonomous_system.number}')

    def _check_as_object(self, misp_object, observed_data, autonomous_system,
                         indicator=None):
        self.assertEqual(misp_object.name, 'asn')
        self._check_misp_object_fields(misp_object, observed_data, autonomous_system.id)
        self._check_as_fields(misp_object, autonomous_system, indicator=indicator)

    def _check_content_ref_object(self, misp_object, observed_data, artifact):
        self.assertEqual(misp_object.name, 'artifact')
        self._check_misp_object_fields(misp_object, observed_data, artifact.id)
        self._check_content_ref_fields(misp_object, artifact)

    def _check_directory_object(self, misp_object, observed_data, directory,
                                indicator=None):
        self.assertEqual(misp_object.name, 'directory')
        self._check_misp_object_fields(misp_object, observed_data, directory.id)
        atime, ctime, mtime = self._check_directory_fields(
            misp_object, directory, directory.id, indicator=indicator
        )
        self.assertEqual(atime, directory.atime)
        self.assertEqual(ctime, directory.ctime)
        self.assertEqual(mtime, directory.mtime)

    def _check_email_address_attribute(self, observed_data, address, email_address):
        self._check_misp_object_fields(address, observed_data, email_address.id)
        self.assertEqual(address.type, 'email')
        self.assertEqual(address.value, email_address.value)

    def _check_email_address_attribute_with_display_name(
            self, observed_data, address, display_name, email_address):
        self._check_misp_object_fields(
            address, observed_data,
            f'{email_address.id} - email - {email_address.value}',
            email_address.id, multiple=True
        )
        self.assertEqual(address.type, 'email')
        self.assertEqual(address.value, email_address.value)
        self._check_misp_object_fields(
            display_name, observed_data,
            f'{email_address.id} - email-dst-display-name - {email_address.display_name}',
            email_address.id, multiple=True
        )
        self.assertEqual(display_name.type, 'email-dst-display-name')
        self.assertEqual(display_name.value, email_address.display_name)

    def _check_email_artifact_object(self, misp_object, observed_data, artifact):
        self.assertEqual(misp_object.name, 'artifact')
        self._check_misp_object_fields(misp_object, observed_data, artifact.id)
        self._check_email_artifact_object_fields(misp_object, artifact)

    def _check_email_file_object(self, misp_object, observed_data, _file):
        self.assertEqual(misp_object.name, 'file')
        self._check_misp_object_fields(misp_object, observed_data, _file.id)
        self._check_email_file_object_fields(misp_object, _file)

    def _check_email_object(self, misp_object, observed_data, email_message,
                            from_address, to_address, cc_address,
                            indicator=None):
        self.assertEqual(misp_object.name, 'email')
        message_id = email_message.id
        self._check_misp_object_fields(misp_object, observed_data, message_id)
        self._check_email_object_fields(
            misp_object, email_message, from_address, to_address, cc_address,
            message_id, f'{message_id} - {from_address.id}',
            f'{message_id} - {to_address.id}', f'{message_id} - {cc_address.id}',
            indicator=indicator
        )

    def _check_file_and_pe_objects(self, observed_data, observable_object,
                                   file_object, pe_object, *sections):
        self.assertEqual(file_object.name, 'file')
        self._check_misp_object_fields(file_object, observed_data, observable_object.id)
        self._check_file_with_pe_fields(file_object, observable_object)
        self.assertEqual(len(file_object.references), 1)
        file_reference = file_object.references[0]
        self.assertEqual(file_reference.referenced_uuid, pe_object.uuid)
        self.assertEqual(file_reference.relationship_type, 'includes')
        self.assertEqual(pe_object.name, 'pe')
        object_id = f'{observable_object.id} - windows-pebinary-ext'
        self._check_misp_object_fields(
            pe_object, observed_data, object_id, multiple=True
        )
        extension = observable_object.extensions['windows-pebinary-ext']
        self._check_pe_fields(pe_object, extension, object_id)
        self.assertEqual(len(pe_object.references), len(sections))
        for reference, section in zip(pe_object.references, sections):
            self.assertEqual(reference.referenced_uuid, section.uuid)
            self.assertEqual(reference.relationship_type, 'includes')
        for index, section in enumerate(sections):
            self.assertEqual(section.name, 'pe-section')
            section_id = f'{object_id} - sections - {index}'
            self._check_misp_object_fields(
                section, observed_data, section_id, multiple=True
            )
            self._check_pe_section_fields(
                section, extension.sections[index], section_id
            )

    def _check_file_object(self, misp_object, observed_data, observable_object,
                           *object_ids, indicator=None):
        self.assertEqual(misp_object.name, 'file')
        self._check_misp_object_fields(
            misp_object, observed_data, observable_object.id, *object_ids
        )
        self._check_file_fields(misp_object, observable_object,
                                indicator=indicator)

    def _check_generic_attribute(
            self, observed_data, observable_object, attribute,
            attribute_type, feature='value'):
        self._check_misp_object_fields(attribute, observed_data, observable_object.id)
        self.assertFalse(attribute.to_ids)
        self.assertEqual(attribute.type, attribute_type)
        self.assertEqual(attribute.value, getattr(observable_object, feature))

    def _check_misp_object_fields(self, misp_object, observed_data, object_id,
                                  *additional_ids, multiple=False):
        if multiple:
            self.assertEqual(misp_object.uuid, uuid5(UUIDv4, object_id))
        else:
            self.assertEqual(misp_object.uuid, object_id.split('--')[1])
        comments = (
            f'Observed Data ID: {additional_id}'
            if additional_id.startswith('observed-data--') else
            f'Observable object ID: {additional_id}'
            for additional_id in additional_ids
        )
        self.assertEqual(
            misp_object.comment,
            f"Observed Data ID: {f' - '.join((observed_data.id, *comments))}"
        )
        if not (observed_data.modified == observed_data.first_observed == observed_data.last_observed):
            self.assertEqual(misp_object.first_seen, observed_data.first_observed)
            self.assertEqual(misp_object.last_seen, observed_data.last_observed)
        self.assertEqual(misp_object.timestamp, observed_data.modified)

    def _check_missing_observable_object_error(self, observable_ref, object_id):
        """The only error names the missing observable object and the
        observable object referencing it."""
        self.assertEqual(
            self._reported_messages(self.parser.errors),
            [
                f'Missing Observable object with id {observable_ref} '
                'mentioned as object reference in Observable object with id '
                f'{object_id}.'
            ]
        )

    def _check_network_socket_observable_attributes(
            self, attributes, network_traffic, src_ip, dst_ip):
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
                ('text', 'socket-type', 'SOCK_STREAM'),
                ('text', 'state', 'blocking'),
                ('text', 'state', 'listening'),
                ('ip-src', 'ip-src', '198.51.100.2'),
                ('ip-dst', 'ip-dst', '203.0.113.1')
            ]
        )
        object_id = network_traffic.id
        prefixes = (
            *(object_id,) * 9, *(f'{object_id} - socket-ext',) * 4,
            f'{object_id} - {src_ip.id}', f'{object_id} - {dst_ip.id}'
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

    def _check_network_traffic_fields(self, attributes, network_traffic,
                                      src_ip, dst_ip, indicator=None):
        src_port, dst_port, src_return, dst_return, *protocols, ip_src, ip_dst = attributes
        object_id = network_traffic.id
        pattern = self._get_compiled_pattern(indicator) if indicator is not None else {}
        pattern_values = [value[-1] for value in pattern.get('network-traffic', [])]
        self.assertEqual(src_port.type, 'port')
        self.assertEqual(src_port.object_relation, 'src_port')
        self.assertEqual(src_port.value, network_traffic.src_port)
        if src_port.value in pattern_values:
            self.assertTrue(src_port.to_ids)
            self.assertEqual(
                src_port.uuid,
                uuid5(
                    UUIDv4,
                    f'{indicator.id} - {object_id} - src_port - {src_port.value}'
                )
            )
        else:
            self.assertFalse(src_port.to_ids)
            self.assertEqual(
                src_port.uuid,
                uuid5(UUIDv4, f'{object_id} - src_port - {src_port.value}')
            )
        self.assertEqual(dst_port.type, 'port')
        self.assertEqual(dst_port.object_relation, 'dst_port')
        self.assertEqual(dst_port.value, network_traffic.dst_port)
        self.assertFalse(dst_port.to_ids)
        self.assertEqual(
            dst_port.uuid,
            uuid5(UUIDv4, f'{object_id} - dst_port - {dst_port.value}')
        )
        for index, protocol in enumerate(protocols):
            protocol_value = network_traffic.protocols[index].upper()
            self.assertEqual(protocol.type, 'text')
            self.assertEqual(protocol.object_relation, 'protocol')
            self.assertEqual(protocol.value, protocol_value)
            if protocol_value.lower() in pattern_values:
                self.assertTrue(protocol.to_ids)
                self.assertEqual(
                    protocol.uuid,
                    uuid5(
                        UUIDv4,
                        f'{indicator.id} - {object_id} - protocol - {protocol_value}'
                    )
                )
            else:
                self.assertFalse(protocol.to_ids)
                self.assertEqual(
                    protocol.uuid,
                    uuid5(
                        UUIDv4,
                        f'{object_id} - protocol - {protocol_value}'
                    )
                )
        self.assertEqual(ip_src.type, 'ip-src')
        self.assertEqual(ip_src.object_relation, 'src_ip')
        self.assertEqual(ip_src.value, src_ip.value)
        if src_ip.value in pattern_values:
            self.assertTrue(ip_src.to_ids)
            self.assertEqual(
                ip_src.uuid,
                uuid5(
                    UUIDv4,
                    f'{indicator.id} - {object_id} - {src_ip.id} - src_ip - {src_ip.value}'
                )
            )
        else:
            self.assertFalse(ip_src.to_ids)
            self.assertEqual(
                ip_src.uuid,
                uuid5(
                    UUIDv4,
                    f'{object_id} - {src_ip.id} - src_ip - {src_ip.value}'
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
                    f'{indicator.id} - {object_id} - {dst_ip.id} - dst_ip - {dst_ip.value}'
                )
            )
        else:
            self.assertFalse(ip_dst.to_ids)
            self.assertEqual(
                ip_dst.uuid,
                uuid5(
                    UUIDv4,
                    f'{object_id} - {dst_ip.id} - dst_ip - {dst_ip.value}'
                )
            )
        return src_return, dst_return

    def _check_network_traffic_object_with_packet_counts(
            self, misp_object, obbserved_data, network_traffic,
            src_ip, dst_ip, attributes_count, indicator=None):
        self.assertEqual(misp_object.name, 'network-traffic')
        self._check_misp_object_fields(
            misp_object, obbserved_data, network_traffic.id
        )
        self._check_network_traffic_packet_counts(
            misp_object, network_traffic, src_ip, dst_ip, attributes_count,
            indicator=indicator
        )

    def _check_network_traffic_object_with_packet_sizes(
            self, misp_object, observed_data, network_traffic,
            src_ip, dst_ip, attributes_count, indicator=None):
        self.assertEqual(misp_object.name, 'network-traffic')
        self._check_misp_object_fields(
            misp_object, observed_data, network_traffic.id
        )
        self._check_network_traffic_packet_sizes(
            misp_object, network_traffic, src_ip, dst_ip, attributes_count,
            indicator=indicator
        )

    def _check_network_traffic_packet_counts(self, misp_object, network_traffic,
                                             src_ip, dst_ip, attributes_count,
                                             indicator=None):
        attributes = misp_object.attributes
        self.assertEqual(len(attributes), attributes_count)
        src_packets, dst_packets = self._check_network_traffic_fields(
            attributes, network_traffic, src_ip, dst_ip, indicator=indicator
        )
        self.assertEqual(src_packets.type, 'counter')
        self.assertEqual(src_packets.object_relation, 'src_packets')
        self.assertEqual(src_packets.value, network_traffic.src_packets)
        self.assertEqual(
            src_packets.uuid,
            uuid5(
                UUIDv4,
                f'{network_traffic.id} - src_packets - {src_packets.value}'
            )
        )
        self.assertEqual(dst_packets.type, 'counter')
        self.assertEqual(dst_packets.object_relation, 'dst_packets')
        self.assertEqual(dst_packets.value, network_traffic.dst_packets)
        self.assertEqual(
            dst_packets.uuid,
            uuid5(
                UUIDv4,
                f'{network_traffic.id} - dst_packets - {dst_packets.value}'
            )
        )

    def _check_network_traffic_packet_sizes(self, misp_object, network_traffic,
                                            src_ip, dst_ip, attributes_count,
                                            indicator=None):
        attributes = misp_object.attributes
        self.assertEqual(len(attributes), attributes_count)
        src_bytes, dst_bytes = self._check_network_traffic_fields(
            attributes, network_traffic, src_ip, dst_ip, indicator=indicator
        )
        self.assertEqual(src_bytes.type, 'size-in-bytes')
        self.assertEqual(src_bytes.object_relation, 'src_byte_count')
        self.assertEqual(src_bytes.value, network_traffic.src_byte_count)
        self.assertEqual(
            src_bytes.uuid,
            uuid5(
                UUIDv4,
                f'{network_traffic.id} - src_byte_count - {src_bytes.value}'
            )
        )
        self.assertEqual(dst_bytes.type, 'size-in-bytes')
        self.assertEqual(dst_bytes.object_relation, 'dst_byte_count')
        self.assertEqual(dst_bytes.value, network_traffic.dst_byte_count)
        self.assertEqual(
            dst_bytes.uuid,
            uuid5(
                UUIDv4,
                f'{network_traffic.id} - dst_byte_count - {dst_bytes.value}'
            )
        )

    def _check_registry_key_object(
            self, misp_object, observed_data, registry_key, *values,
            indicator=None):
        self.assertEqual(misp_object.name, 'registry-key')
        self._check_misp_object_fields(misp_object, observed_data, registry_key.id)
        if values:
            modified = self._check_registry_key_fields(
                misp_object, registry_key, indicator=indicator
            )
            for index, value_object in enumerate(values):
                object_id = f'{registry_key.id} - values - {index}'
                self.assertEqual(value_object.name, 'registry-key-value')
                self._check_misp_object_fields(
                    value_object, observed_data, object_id, multiple=True
                )
                self._check_registry_key_value_fields(
                    value_object, registry_key['values'][index], object_id
                )
        else:
            modified = self._check_registry_key_with_values_fields(
                misp_object, registry_key
            )
        self.assertEqual(modified.value, registry_key.modified_time)

    def _check_registry_key_references(self, creator_user, regkey1, regkey2, *value_uuids):
        self.assertEqual(len(creator_user.references), 2)
        reference1, reference2 = creator_user.references
        self.assertEqual(reference1.referenced_uuid, regkey1.uuid)
        self.assertEqual(reference2.referenced_uuid, regkey2.uuid)
        self._assert_multiple_equal(
            reference1.relationship_type,
            reference2.relationship_type,
            'creates'
        )
        for reference, value_uuid in zip(regkey1.references, value_uuids):
            self.assertEqual(reference.referenced_uuid, value_uuid)
            self.assertEqual(reference.relationship_type, 'contains')

    def _check_software_object(self, misp_object, observed_data, software,
                               indicator=None):
        self.assertEqual(misp_object.name, 'software')
        self._check_misp_object_fields(misp_object, observed_data, software.id)
        self._check_software_fields(misp_object, software, indicator=indicator)

    def _check_user_account_object(self, misp_object, user_account):
        self.assertEqual(len(misp_object.attributes), 11)
        self._check_user_account_fields(
            misp_object.attributes[:7], user_account
        )
        self._check_user_account_timeline_fields(
            misp_object.attributes[7:-1], user_account
        )
        password_last_changed = misp_object.attributes[-1]
        self.assertEqual(
            password_last_changed.object_relation, 'password_last_changed'
        )
        self.assertEqual(
            password_last_changed.value, user_account.credential_last_changed
        )
        self.assertEqual(
            password_last_changed.uuid,
            uuid5(
                UUIDv4,
                f'{user_account.id} - password_last_changed'
                f' - {password_last_changed.value}'
            )
        )

    def _check_wrapped_observable_objects(self, stix_objects, misp_content):
        (artifact1, artifact2, artifact3,
         AS1, AS2, AS3, AS4,
         directory1, directory2, directory3,
         domain1, domain2, domain3,
         domain4, ipv4_1, ipv6_1, domain5,
         email_addr1, email_addr2, email_addr3, email_addr4,
         email_message, email_addr5, email_addr6, email_addr7, artifact4, file1,
         file2, directory4, artifact5, file3, file4,
         ipv4_2, ipv6_2, ipv4_3,
         mac1, mac2, mac3,
         mutex1, mutex2, mutex3,
         ipv4_4, ipv4_5, ipv4_6, nt1, nt2, ipv4_7, ipv4_8, nt3, nt4, artifact6,
         process1, process2, file5, process3, file6, process4,
         regkey1, regkey2, regkey3, user1,
         software1, software2, software3,
         url1, url2, url3,
         user_account2, user_account3, user_account4,
         x509_cert1, x509_cert2, x509_cert3) = stix_objects
        (ntObj1, ntObj2, ntObj3, artifactObj1, ntObj4,
         emailObj, artifactObj2, fileObj1,
         processObj1, fileObj2, processObj2, procOrFile1, procOrFile2, processObj4,
         fileObj4, directoryObj1, artifactObj3, fileObj5, fileObj6, *PEs,
         regkeyObj1, regkeyObj2, valueObj1, valueObj2, userObj1, regkeyObj3,
         artifactObj4, artifactObj5, artifactObj6,
         asn1, asn2,
         directoryObj2, directoryObj3, directoryObj4,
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

        ########################################################################
        #                       NETWORK TRAFFIC OBJECTS.                       #
        ########################################################################
        self._assert_multiple_equal(
            ntObj1.name, ntObj2.name, ntObj3.name, ntObj4.name,
            'network-traffic'
        )
        self.assertEqual(ntObj1.uuid, nt1.id.split('--')[1])
        self._check_wrapped_network_traffic_object(
            ntObj1, nt1.id, ipv4_4.id, ipv4_5.id, 8,
            (ntObj2.uuid, 'encapsulates')
        )
        self.assertEqual(ntObj2.uuid, nt2.id.split('--')[1])
        self._check_wrapped_network_traffic_object(
            ntObj2, nt2.id, ipv4_4.id, ipv4_6.id, 9,
            (ntObj1.uuid, 'encapsulated-by')
        )
        self.assertEqual(ntObj3.uuid, nt3.id.split('--')[1])
        self._check_wrapped_network_traffic_object(
            ntObj3, nt3.id, ipv4_5.id, ipv4_7.id, 9,
            (artifactObj1.uuid, 'source-sent'), (ntObj4.uuid, 'encapsulates')
        )
        self.assertEqual(ntObj4.uuid, nt4.id.split('--')[1])
        self._check_wrapped_network_traffic_object(
            ntObj4, nt4.id, ipv4_7.id, ipv4_8.id, 10,
            (artifactObj1.uuid, 'destination-sent'),
            (ntObj3.uuid, 'encapsulated-by')
        )
        self.assertEqual(artifactObj1.name, 'artifact')
        self.assertEqual(artifactObj1.uuid, artifact6.id.split('--')[1])
        self._check_wrapped_attributes(artifact6.id, *artifactObj1.attributes)

        ########################################################################
        #                          EMAIL MESSAGE OBJECT.                       #
        ########################################################################
        self.assertEqual(emailObj.name, 'email')
        self.assertEqual(emailObj.uuid, email_message.id.split('--')[1])
        received_header_ip, from_dn = self._check_wrapped_email_object(
            emailObj, email_message.id, email_addr5.id, email_addr6.id,
            email_addr7.id, artifactObj2.uuid, fileObj1.uuid
        )
        self._check_wrapped_attribute(received_header_ip, email_message.id)
        self._check_wrapped_attribute(
            from_dn, f'{email_message.id} - {email_addr5.id}'
        )
        self.assertEqual(artifactObj2.name, 'artifact')
        self.assertEqual(artifactObj2.uuid, artifact4.id.split('--')[1])
        self.assertEqual(len(artifactObj2.attributes), 3)
        payload_bin, *artifactObj2_attributes = artifactObj2.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{artifact4.id} - payload_bin - {payload_data}')
        )
        self._check_wrapped_attributes(artifact4.id, *artifactObj2_attributes)
        self.assertEqual(fileObj1.name, 'file')
        self.assertEqual(fileObj1.uuid, file1.id.split('--')[1])
        self._check_wrapped_attributes(file1.id, *fileObj1.attributes)

        ########################################################################
        #                            PROCESS OBJECTS.                          #
        ########################################################################
        self._assert_multiple_equal(
            processObj1.name, processObj2.name, processObj4.name, 'process'
        )
        self.assertEqual(fileObj2.name, 'file')
        self.assertEqual(processObj1.uuid, process1.id.split('--')[1])
        self.assertEqual(len(processObj1.attributes), 3)
        self._check_wrapped_attributes(process1.id, *processObj1.attributes)
        self.assertEqual(len(processObj1.references), 3)
        file_ref, parent_ref, child_ref = processObj1.references
        self.assertEqual(file_ref.relationship_type, 'executes')
        self.assertEqual(parent_ref.relationship_type, 'child-of')
        self.assertEqual(child_ref.relationship_type, 'parent-of')
        self.assertEqual(child_ref.referenced_uuid, process3.id.split('--')[1])
        self._assert_multiple_equal(
            file_ref.referenced_uuid, fileObj2.uuid, file6.id.split('--')[1]
        )
        self.assertEqual(len(fileObj2.attributes), 4)
        self._check_wrapped_attributes(file6.id, *fileObj2.attributes)
        self._assert_multiple_equal(
            parent_ref.referenced_uuid, processObj2.uuid,
            process2.id.split('--')[1]
        )
        self.assertEqual(len(processObj2.attributes), 6)
        self._check_wrapped_attributes(process2.id, *processObj2.attributes)
        self.assertEqual(len(processObj2.references), 1)
        binary_ref = processObj2.references[0]
        self.assertEqual(binary_ref.relationship_type, 'executes')
        file5_id = file5.id.split('--')[1]
        self.assertEqual(binary_ref.referenced_uuid, file5_id)
        process3_id = process3.id.split('--')[1]
        for misp_object in (procOrFile1, procOrFile2):
            if misp_object.uuid == file5_id:
                self.assertEqual(misp_object.name, 'file')
                self.assertEqual(len(misp_object.attributes), 4)
                self._check_wrapped_attributes(
                    file5.id, *misp_object.attributes
                )
                continue
            if misp_object.uuid == process3_id:
                self.assertEqual(misp_object.name, 'process')
                self.assertEqual(len(misp_object.attributes), 2)
                self._check_wrapped_attributes(
                    process3.id, *misp_object.attributes
                )
                continue
            self.fail(f'Unexpected process of file MISP Object with id {misp_object.uuid}')
        self.assertEqual(processObj4.uuid, process4.id.split('--')[1])
        self.assertEqual(len(processObj4.attributes), 3)
        self._check_wrapped_attributes(process4.id, *processObj4.attributes)

        ########################################################################
        #                             FILE OBJECTS                             #
        ########################################################################
        self._assert_multiple_equal(
            fileObj4.name, fileObj5.name, fileObj6.name, 'file'
        )
        self.assertEqual(len(fileObj4.attributes), 6)
        self._check_wrapped_attributes(file2.id, *fileObj4.attributes)
        self.assertEqual(len(fileObj4.references), 1)
        parent_ref = fileObj4.references[0]
        self.assertEqual(parent_ref.relationship_type, 'contained-in')
        self.assertEqual(directoryObj1.name, 'directory')
        self.assertEqual(len(directoryObj1.attributes), 1)
        self._check_wrapped_attributes(directory4.id, *directoryObj1.attributes)
        self.assertEqual(artifactObj3.name, 'artifact')
        self.assertEqual(artifactObj3.uuid, artifact5.id.split('--')[1])
        self.assertEqual(len(artifactObj3.attributes), 5)
        payload_bin, *artifactObj3_attributes = artifactObj3.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{artifact5.id} - payload_bin - {payload_data}')
        )
        self._check_wrapped_attributes(artifact5.id, *artifactObj3_attributes)
        self.assertEqual(len(artifactObj3.references), 1)
        content_ref = artifactObj3.references[0]
        self.assertEqual(content_ref.relationship_type, 'content-of')
        self.assertEqual(fileObj5.uuid, file3.id.split('--')[1])
        self.assertEqual(len(fileObj5.attributes), 3)
        self._check_wrapped_attributes(file3.id, *fileObj5.attributes)
        self.assertEqual(len(fileObj5.references), 2)
        contains_file_ref, contains_directory_ref = fileObj5.references
        self._assert_multiple_equal(
            contains_file_ref.relationship_type,
            contains_directory_ref.relationship_type,
            'contains'
        )
        self._assert_multiple_equal(
            content_ref.referenced_uuid, contains_file_ref.referenced_uuid,
            fileObj4.uuid, file2.id.split('--')[1]
        )
        self._assert_multiple_equal(
            parent_ref.referenced_uuid, contains_directory_ref.referenced_uuid,
            directoryObj1.uuid, directory4.id.split('--')[1]
        )
        self.assertEqual(fileObj6.uuid, file4.id.split('--')[1])
        self.assertEqual(len(fileObj6.attributes), 7)
        self._check_wrapped_attributes(file4.id, *fileObj6.attributes)
        self.assertEqual(len(fileObj6.references), 1)
        pe_ref = fileObj6.references[0]
        self.assertEqual(pe_ref.relationship_type, 'includes')
        pe_object, *section_objects = PEs
        self.assertEqual(pe_object.name, 'pe')
        pe_id = f'{file4.id} - windows-pebinary-ext'
        self._assert_multiple_equal(
            pe_ref.referenced_uuid, pe_object.uuid, uuid5(UUIDv4, pe_id)
        )
        self.assertEqual(len(pe_object.attributes), 3)
        self._check_wrapped_attributes(pe_id, *pe_object.attributes)
        for section_ref, section in zip(pe_object.references, enumerate(section_objects)):
            index, section_object = section
            object_id = f'{pe_id} - sections - {index}'
            self.assertEqual(section_ref.relationship_type, 'includes')
            self._assert_multiple_equal(
                section_ref.referenced_uuid, section_object.uuid,
                uuid5(UUIDv4, f'{pe_id} - sections - {index}')
            )
            self.assertEqual(section_object.name, 'pe-section')
            self.assertEqual(len(section_object.attributes), 4)
            self._check_wrapped_attributes(object_id, *section_object.attributes)

        ########################################################################
        #                         REGISTRY KEY OBJECTS                         #
        ########################################################################
        self._assert_multiple_equal(
            regkeyObj1.name, regkeyObj2.name, regkeyObj3.name, 'registry-key'
        )
        self._assert_multiple_equal(
            valueObj1.name, valueObj2.name, 'registry-key-value'
        )
        self.assertEqual(regkeyObj1.uuid, regkey1.id.split('--')[1])
        self.assertEqual(len(regkeyObj1.attributes), 5)
        self._check_wrapped_attributes(regkey1.id, *regkeyObj1.attributes)
        self.assertEqual(len(regkeyObj2.attributes), 2)
        self._check_wrapped_attributes(regkey2.id, *regkeyObj2.attributes)
        self.assertEqual(len(regkeyObj2.references), 2)
        for value_ref, value in zip(regkeyObj2.references, enumerate((valueObj1, valueObj2))):
            self.assertEqual(value_ref.relationship_type, 'contains')
            index, value_object = value
            value_id = f'{regkey2.id} - values - {index}'
            self._assert_multiple_equal(
                value_ref.referenced_uuid, value_object.uuid,
                uuid5(UUIDv4, value_id)
            )
            self.assertEqual(len(value_object.attributes), 3)
            self._check_wrapped_attributes(value_id, *value_object.attributes)
        self.assertEqual(userObj1.name, 'user-account')
        self.assertEqual(userObj1.uuid, user1.id.split('--')[1])
        self.assertEqual(len(userObj1.attributes), 4)
        self._check_wrapped_attributes(user1.id, *userObj1.attributes)
        self.assertEqual(len(userObj1.references), 2)
        creates1_ref, creates2_ref = userObj1.references
        self._assert_multiple_equal(
            creates1_ref.relationship_type, creates2_ref.relationship_type,
            'creates'
        )
        self._assert_multiple_equal(
            creates1_ref.referenced_uuid, regkeyObj2.uuid,
            regkey2.id.split('--')[1]
        )
        self._assert_multiple_equal(
            creates2_ref.referenced_uuid, regkeyObj3.uuid,
            regkey3.id.split('--')[1]
        )
        self.assertEqual(len(regkeyObj3.attributes), 5)
        self._check_wrapped_attributes(regkey3.id, *regkeyObj3.attributes)

        ########################################################################
        #                           ARTIFACT OBJECTS                           #
        ########################################################################
        self._assert_multiple_equal(
            artifactObj4.name, artifactObj5.name, artifactObj6.name, 'artifact'
        )
        self.assertEqual(artifactObj4.uuid, artifact1.id.split('--')[1])
        self.assertEqual(len(artifactObj4.attributes), 6)
        payload_bin, *artifactObj4_attributes = artifactObj4.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{artifact1.id} - payload_bin - {payload_data}')
        )
        self._check_wrapped_attributes(artifact1.id, *artifactObj4_attributes)
        self.assertEqual(artifactObj5.uuid, artifact2.id.split('--')[1])
        self._check_wrapped_attributes(artifact2.id, *artifactObj5.attributes)
        self.assertEqual(artifactObj6.uuid, artifact3.id.split('--')[1])
        self.assertEqual(len(artifactObj6.attributes), 6)
        payload_bin, *artifactObj6_attributes = artifactObj6.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{artifact3.id} - payload_bin - {payload_data}')
        )
        self._check_wrapped_attributes(artifact3.id, *artifactObj6_attributes)


        ########################################################################
        #                      AUTONOMOUS SYSTEM OBJECTS.                      #
        ########################################################################
        self._assert_multiple_equal(asn1.name, asn2.name, 'asn')
        self.assertEqual(asn1.uuid, AS1.id.split('--')[1])
        self._check_wrapped_attributes(AS1.id, *asn1.attributes)
        self.assertEqual(asn2.uuid, AS3.id.split('--')[1])
        self._check_wrapped_attributes(AS3.id, *asn2.attributes)

        ########################################################################
        #                          DIRECTORY OBJECTS.                          #
        ########################################################################
        self._assert_multiple_equal(
            directoryObj2.name, directoryObj3.name,
            directoryObj4.name, 'directory'
        )
        self.assertEqual(directoryObj2.uuid, directory1.id.split('--')[1])
        self.assertEqual(len(directoryObj2.attributes), 5)
        self._check_wrapped_attributes(directory1.id, *directoryObj2.attributes)
        self.assertEqual(directoryObj3.uuid, directory2.id.split('--')[1])
        self.assertEqual(len(directoryObj3.attributes), 5)
        self._check_wrapped_attributes(directory2.id, *directoryObj3.attributes)
        self.assertEqual(directoryObj4.uuid, directory3.id.split('--')[1])
        self.assertEqual(len(directoryObj4.attributes), 5)
        self._check_wrapped_attributes(directory3.id, *directoryObj4.attributes)

        ########################################################################
        #                          DOMAIN-IP OBJECTS.                          #
        ########################################################################
        self._assert_multiple_equal(
            domainIpObj1.name, domainIpObj2.name, 'domain-ip'
        )
        self.assertEqual(domainIpObj1.uuid, domain4.id.split('--')[1])
        domainAttribute1, ipAttribute1, ipAttribute2 = domainIpObj1.attributes
        self.assertEqual(
            domainAttribute1.uuid,
            uuid5(UUIDv4, f'{domain4.id} - domain - {domain4.value}')
        )
        self.assertEqual(
            ipAttribute1.uuid,
            uuid5(UUIDv4, f'{domain4.id} - {ipv4_1.id} - ip - {ipv4_1.value}')
        )
        self.assertEqual(
            ipAttribute2.uuid,
            uuid5(UUIDv4, f'{domain4.id} - {ipv6_1.id} - ip - {ipv6_1.value}')
        )
        self.assertEqual(domainIpObj1.references, [])
        self.assertEqual(domainIpObj2.uuid, domain5.id.split('--')[1])
        self.assertEqual(len(domainIpObj2.attributes), 1)
        domainAttribute2 = domainIpObj2.attributes[0]
        self.assertEqual(
            domainAttribute2.uuid,
            uuid5(UUIDv4, f'{domain5.id} - domain - {domain5.value}')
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
        self.assertEqual(softwareObj1.uuid, software1.id.split('--')[1])
        self.assertEqual(len(softwareObj1.attributes), 4)
        self._check_wrapped_attributes(software1.id, *softwareObj1.attributes)
        self.assertEqual(softwareObj2.uuid, software2.id.split('--')[1])
        self.assertEqual(len(softwareObj2.attributes), 4)
        self._check_wrapped_attributes(software2.id, *softwareObj2.attributes)
        self.assertEqual(softwareObj3.uuid, software3.id.split('--')[1])
        self.assertEqual(len(softwareObj3.attributes), 8)
        self._check_wrapped_attributes(software3.id, *softwareObj3.attributes)

        ########################################################################
        #                         USER-ACCOUNT OBJECTS                         #
        ########################################################################
        self._assert_multiple_equal(
            userObj2.name, userObj3.name, userObj4.name, 'user-account'
        )
        self.assertEqual(userObj2.uuid, user_account2.id.split('--')[1])
        self.assertEqual(len(userObj2.attributes), 11)
        self._check_wrapped_attributes(user_account2.id, *userObj2.attributes)
        self.assertEqual(userObj3.uuid, user_account3.id.split('--')[1])
        self.assertEqual(len(userObj3.attributes), 4)
        self._check_wrapped_attributes(user_account3.id, *userObj3.attributes)
        self.assertEqual(userObj4.uuid, user_account4.id.split('--')[1])
        self.assertEqual(len(userObj4.attributes), 11)
        self._check_wrapped_attributes(user_account4.id, *userObj4.attributes)

        ########################################################################
        #                             X509 OBJECTS                             #
        ########################################################################
        self._assert_multiple_equal(
            x509Obj1.name, x509Obj2.name, x509Obj3.name, 'x509'
        )
        self.assertEqual(x509Obj1.uuid, x509_cert1.id.split('--')[1])
        self.assertEqual(len(x509Obj1.attributes), 14)
        self._check_wrapped_attributes(x509_cert1.id, *x509Obj1.attributes)
        self.assertEqual(x509Obj2.uuid, x509_cert2.id.split('--')[1])
        self.assertEqual(len(x509Obj2.attributes), 14)
        self._check_wrapped_attributes(x509_cert2.id, *x509Obj2.attributes)
        self.assertEqual(x509Obj3.uuid, x509_cert3.id.split('--')[1])
        self.assertEqual(len(x509Obj3.attributes), 14)
        self._check_wrapped_attributes(x509_cert3.id, *x509Obj3.attributes)

        ########################################################################
        #                     AUTONOMOUS SYSTEM ATTRIBUTES                     #
        ########################################################################
        self._assert_multiple_equal(asAttr1.type, asAttr2.type, 'AS')
        self.assertEqual(asAttr1.uuid, AS2.id.split('--')[1])
        self.assertEqual(asAttr2.uuid, AS4.id.split('--')[1])

        ########################################################################
        #                          DOMAIN ATTRIBUTES.                          #
        ########################################################################
        self._assert_multiple_equal(
            domainAttr1.type, domainAttr2.type, domainAttr3.type, 'domain'
        )
        self.assertEqual(domainAttr1.uuid, domain1.id.split('--')[1])
        self.assertEqual(domainAttr2.uuid, domain2.id.split('--')[1])
        self.assertEqual(domainAttr3.uuid, domain3.id.split('--')[1])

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
        self.assertEqual(
            emailAttr1.uuid,
            uuid5(UUIDv4, f'{email_addr1.id} - email - {email_addr1.value}')
        )
        self.assertEqual(
            dnAttr1.uuid,
            uuid5(
                UUIDv4, ' - '.join(
                    (
                        email_addr1.id, 'email-dst-display-name',
                        email_addr1.display_name
                    )
                )
            )
        )
        self.assertEqual(emailAttr2.uuid, email_addr2.id.split('--')[1])
        self.assertEqual(
            emailAttr3.uuid,
            uuid5(UUIDv4, f'{email_addr3.id} - email - {email_addr3.value}')
        )
        self.assertEqual(
            dnAttr2.uuid,
            uuid5(
                UUIDv4, ' - '.join(
                    (
                        email_addr3.id, 'email-dst-display-name',
                        email_addr3.display_name
                    )
                )
            )
        )
        self.assertEqual(emailAttr4.uuid, email_addr4.id.split('--')[1])

        ########################################################################
        #                            IP ATTRIBUTES.                            #
        ########################################################################
        self._assert_multiple_equal(
            ipAttr1.type, ipAttr2.type, ipAttr3.type, 'ip-dst'
        )
        self.assertEqual(ipAttr1.uuid, ipv4_2.id.split('--')[1])
        self.assertEqual(ipAttr2.uuid, ipv4_3.id.split('--')[1])
        self.assertEqual(ipAttr3.uuid, ipv6_2.id.split('--')[1])

        ########################################################################
        #                            MAC ATTRIBUTES                            #
        ########################################################################
        self._assert_multiple_equal(
            macAttr1.type, macAttr2.type, macAttr3.type, 'mac-address'
        )
        self.assertEqual(macAttr1.uuid, mac1.id.split('--')[1])
        self.assertEqual(macAttr2.uuid, mac2.id.split('--')[1])
        self.assertEqual(macAttr3.uuid, mac3.id.split('--')[1])

        ########################################################################
        #                           MUTEX ATTRIBUTES                           #
        ########################################################################
        self._assert_multiple_equal(
            mutexAttr1.type, mutexAttr2.type, mutexAttr3.type, 'mutex'
        )
        self.assertEqual(mutexAttr1.uuid, mutex1.id.split('--')[1])
        self.assertEqual(mutexAttr2.uuid, mutex2.id.split('--')[1])
        self.assertEqual(mutexAttr3.uuid, mutex3.id.split('--')[1])

        ########################################################################
        #                            URL ATTRIBUTES                            #
        ########################################################################
        self._assert_multiple_equal(
            urlAttr1.type, urlAttr2.type, urlAttr3.type, 'url'
        )
        self.assertEqual(urlAttr1.uuid, url1.id.split('--')[1])
        self.assertEqual(urlAttr2.uuid, url2.id.split('--')[1])
        self.assertEqual(urlAttr3.uuid, url3.id.split('--')[1])

    def _check_x509_object(self, misp_object, observed_data, x509,
                           indicator=None):
        self.assertEqual(misp_object.name, 'x509')
        self._check_misp_object_fields(misp_object, observed_data, x509.id)
        self._check_x509_fields(misp_object, x509, indicator=indicator)

    def test_stix21_bundle_with_artifact_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_artifact_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, artifact1, artifact2, artifact3 = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects

        self._check_artifact_object(multiple1, od1, artifact1)

        self.assertEqual(multiple2.name, 'artifact')
        self._check_misp_object_fields(multiple2, od1, artifact2.id)
        self._check_artifact_with_url_fields(multiple2, artifact2, artifact2.id)

        self._check_artifact_object(single, od2, artifact3)
        self._populate_ext_observed_data_documentation(
            misp_object=single, observed_data=[od2, artifact3]
        )

    def test_stix21_bundle_with_artifact_observable(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_artifact_observables()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, artifact1, artifact2 = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 2)
        misp_object1, misp_object2 = misp_objects
        self._assert_multiple_equal(misp_object1.name, misp_object2.name, 'artifact')

        self.assertEqual(misp_object1.uuid, artifact1.id.split('--')[1])
        self._check_artifact_with_url_fields(misp_object1, artifact1, artifact1.id)

        self.assertEqual(misp_object2.uuid, artifact2.id.split('--')[1])
        self._check_artifact_fields(misp_object2, artifact2, artifact2.id)
        self._populate_ext_observable_documentation(
            misp_object=misp_object2, observable=artifact2
        )

    def test_stix21_bundle_with_as_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_as_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, od3, as1, as2, as3, as4 = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_content), 4)
        m_object, s_object, m_attribute, s_attribute = misp_content

        self._check_as_object(m_object, od1, as1)
        self._check_as_object(s_object, od2, as3)

        self._check_as_attribute(m_attribute, od1, as2)
        self._check_as_attribute(s_attribute, od3, as4)
        self._populate_ext_observed_data_documentation(
            misp_object=s_object, observed_data=[od2, as3]
        )
        self._populate_ext_observed_data_documentation(
            attribute=s_attribute, observed_data=[od3, as4]
        )

    def test_stix21_bundle_with_as_observables(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_as_observables()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, as1, as2 = bundle.objects
        misp_object, attribute = self._check_misp_event_features_from_grouping(event, grouping)

        self.assertEqual(misp_object.name, 'asn')
        self.assertEqual(misp_object.uuid, as1.id.split('--')[1])
        self._check_as_fields(misp_object, as1)

        self.assertEqual(attribute.uuid, as2.id.split('--')[1])
        self.assertEqual(attribute.type, 'AS')
        self.assertEqual(attribute.value, f'AS{as2.number}')
        self._populate_ext_observable_documentation(
            misp_object=misp_object, observable=as1
        )
        self._populate_ext_observable_documentation(
            attribute=attribute, observable=as2
        )

    def test_stix21_bundle_with_directory_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_directory_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, directory1, directory2, directory3 = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        referenced_directory, directory, single_directory = misp_objects

        self._check_directory_object(referenced_directory, od1, directory2)
        self._check_directory_object(directory, od1, directory1)
        self._check_directory_object(single_directory, od2, directory3)
        self._populate_ext_observed_data_documentation(
            misp_object=single_directory, observed_data=[od2, directory3]
        )

        reference1 = directory.references[0]
        self._assert_multiple_equal(
            reference1.referenced_uuid, referenced_directory.uuid,
            directory2.id.split('--')[1]
        )
        self.assertEqual(reference1.relationship_type, 'contains')

        reference2 = referenced_directory.references[0]
        self._assert_multiple_equal(
            reference2.referenced_uuid, single_directory.uuid,
            directory3.id.split('--')[1]
        )
        self.assertEqual(reference2.relationship_type, 'contains')

    def test_stix21_bundle_with_directory_dangling_content(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_directory_dangling_content()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        _, grouping, directory, contained = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(
            self.parser.misp_event, grouping
        )
        self.assertEqual(len(misp_objects), 2)
        directory_object, contained_object = misp_objects
        self._assert_multiple_equal(
            directory_object.name, contained_object.name, 'directory'
        )
        self.assertEqual(directory_object.uuid, directory.id.split('--')[1])
        self.assertEqual(contained_object.uuid, contained.id.split('--')[1])
        self.assertEqual(len(directory_object.references), 1)
        reference = directory_object.references[0]
        self.assertEqual(reference.referenced_uuid, contained_object.uuid)
        self.assertEqual(reference.relationship_type, 'contains')
        self._check_missing_observable_object_error(
            directory.contains_refs[0], directory.id
        )

    def test_stix21_bundle_with_directory_observables(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_directory_observables()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, directory1, directory2 = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 2)
        misp_object1, misp_object2 = misp_objects
        self._assert_multiple_equal(misp_object1.name, misp_object2.name, 'directory')

        self.assertEqual(misp_object1.uuid, directory1.id.split('--')[1])
        self._check_directory_fields(misp_object1, directory1)
        reference = misp_object1.references[0]
        self.assertEqual(reference.relationship_type, 'contains')
        self._assert_multiple_equal(
            reference.referenced_uuid, misp_object2.uuid,
            directory2.id.split('--')[1]
        )
        self._check_directory_fields(misp_object2, directory2)
        self._populate_ext_observable_documentation(
            misp_object=misp_object1, observable=directory1
        )

    def test_stix21_bundle_with_domain_attributes(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, domain_1, domain_2, domain_3 = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        m_domain1, m_domain2, s_domain = attributes
        self._check_generic_attribute(od1, domain_1, m_domain1, 'domain')
        self._check_generic_attribute(od1, domain_2, m_domain2, 'domain')
        self._check_generic_attribute(od2, domain_3, s_domain, 'domain')
        self._populate_ext_observed_data_documentation(
            attribute=s_domain, observed_data=[od2, domain_3]
        )

    def test_stix21_bundle_with_domain_observable(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_observable()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, domain = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self.assertEqual(attribute.uuid, domain.id.split('--')[1])
        self.assertEqual(attribute.type, 'domain')
        self.assertEqual(attribute.value, domain.value)
        self._populate_ext_observable_documentation(
            attribute=attribute, observable=domain
        )

    def test_stix21_bundle_with_domain_ip_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_ip_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, domain1, ipv4, ipv6, domain2 = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 2)
        domain_object, domain_ip_object = misp_objects
        self._assert_multiple_equal(
            domain_object.name, domain_ip_object.name, 'domain-ip'
        )

        self._check_misp_object_fields(domain_object, od1, domain2.id)
        self.assertEqual(len(domain_object.attributes), 1)
        domain_attribute = domain_object.attributes[0]
        self._assert_multiple_equal(
            domain_attribute.type, domain_attribute.object_relation, 'domain'
        )
        self.assertEqual(domain_attribute.value, domain2.value)
        self.assertEqual(
            domain_attribute.uuid,
            uuid5(UUIDv4, f'{domain2.id} - domain - {domain2.value}')
        )

        self.assertEqual(len(domain_object.references), 1)
        reference = domain_object.references[0]
        self.assertEqual(reference.referenced_uuid, domain_ip_object.uuid)
        self.assertEqual(reference.relationship_type, 'alias-of')

        self._check_misp_object_fields(domain_ip_object, od2, domain1.id)
        self._check_domain_ip_fields(
            domain_ip_object, domain1, ipv4, ipv6,
            domain1.id, f'{domain1.id} - {ipv4.id}', f'{domain1.id} - {ipv6.id}'
        )
        self._populate_ext_observed_data_documentation(
            misp_object=domain_ip_object, observed_data=[od2, domain1, ipv4, ipv6]
        )

    def test_stix21_bundle_with_domain_ip_dangling_alias(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_ip_dangling_alias()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        _, grouping, domain_name, alias = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            self.parser.misp_event, grouping
        )
        self.assertEqual(len(misp_content), 2)
        domain_object, alias_attribute = misp_content
        self.assertEqual(domain_object.name, 'domain-ip')
        self.assertEqual(len(domain_object.attributes), 1)
        self.assertEqual(domain_object.attributes[0].value, domain_name.value)
        self.assertEqual(alias_attribute.type, 'domain')
        self.assertEqual(alias_attribute.value, alias.value)
        self.assertEqual(len(domain_object.references), 1)
        reference = domain_object.references[0]
        self.assertEqual(reference.referenced_uuid, alias_attribute.uuid)
        self.assertEqual(reference.relationship_type, 'alias-of')
        self._check_missing_observable_object_error(
            domain_name.resolves_to_refs[0], domain_name.id
        )

    def test_stix21_bundle_with_domain_ip_dangling_mac_resolution(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_ip_dangling_mac_resolution()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        _, grouping, domain_name, ip_address, mac_address = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            self.parser.misp_event, grouping
        )
        self.assertEqual(len(misp_content), 2)
        domain_object, mac_attribute = misp_content
        self.assertEqual(domain_object.name, 'domain-ip')
        self.assertEqual(
            [attribute.value for attribute in domain_object.attributes],
            [domain_name.value, ip_address.value]
        )
        self.assertEqual(mac_attribute.type, 'mac-address')
        self.assertEqual(mac_attribute.value, mac_address.value)
        self.assertEqual(len(domain_object.references), 1)
        reference = domain_object.references[0]
        self.assertEqual(reference.referenced_uuid, mac_attribute.uuid)
        self.assertEqual(reference.relationship_type, 'resolves-to')
        self._check_missing_observable_object_error(
            ip_address.resolves_to_refs[0], ip_address.id
        )

    def test_stix21_bundle_with_domain_ip_dangling_resolution(self):
        # A standalone domain-name resolves to an ip-addr the bundle never
        # carries. `_parse_domain_observable_object` used to dereference
        # `_fetch_observable(...)['observable']` with no `None` check,
        # raising a `TypeError` caught only by the generic unparsed-content
        # handler: the domain-ip object was kept, but every resolution after
        # the missing one was cut, and a traceback was reported instead of
        # the specific dangling reference.
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_ip_dangling_resolution()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        _, grouping, domain_name = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(
            self.parser.misp_event, grouping
        )
        self.assertEqual(len(misp_objects), 1)
        domain_object = misp_objects[0]
        self.assertEqual(domain_object.name, 'domain-ip')
        self.assertEqual(len(domain_object.attributes), 1)
        self.assertEqual(domain_object.attributes[0].value, domain_name.value)
        self.assertIn(
            f'Missing Observable object with id {domain_name.resolves_to_refs[0]}',
            '\n'.join(self._reported_messages(self.parser.errors))
        )

    def test_stix21_bundle_with_domain_ip_observables(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_ip_observables()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, domain1, ipv4, ipv6, domain2 = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 2)
        domain_ip_object, domain_object = misp_objects
        self._assert_multiple_equal(
            domain_ip_object.name, domain_object.name, 'domain-ip'
        )

        self.assertEqual(domain_ip_object.uuid, domain1.id.split('--')[1])
        self._check_domain_ip_fields(
            domain_ip_object, domain1, ipv4, ipv6,
            domain1.id, f'{domain1.id} - {ipv4.id}', f'{domain1.id} - {ipv6.id}'
        )

        self.assertEqual(domain_object.uuid, domain2.id.split('--')[1])
        self.assertEqual(len(domain_object.attributes), 1)
        domain_attribute = domain_object.attributes[0]
        self._assert_multiple_equal(
            domain_attribute.type, domain_attribute.object_relation, 'domain'
        )
        self.assertEqual(domain_attribute.value, domain2.value)
        self.assertEqual(
            domain_attribute.uuid,
            uuid5(UUIDv4, f'{domain2.id} - domain - {domain2.value}')
        )

        self.assertEqual(len(domain_object.references), 1)
        reference = domain_object.references[0]
        self.assertEqual(reference.referenced_uuid, domain_ip_object.uuid)
        self.assertEqual(reference.relationship_type, 'alias-of')
        self._populate_ext_observable_documentation(
            misp_object=domain_ip_object, observable=domain1
        )

    def test_stix21_bundle_with_email_address_attributes(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_email_address_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, od3, ea1, ea2, ea3, ea4 = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 6)
        mm_address, mm_display_name, ms_address, sm_address, sm_display_name, ss_address = attributes

        self._check_email_address_attribute_with_display_name(
            od1, mm_address, mm_display_name, ea1
        )
        self._check_email_address_attribute(od1, ms_address, ea2)

        self._check_email_address_attribute_with_display_name(
            od2, sm_address, sm_display_name, ea3
        )
        self._check_email_address_attribute(od3, ss_address, ea4)
        self._populate_ext_observed_data_documentation(
            attribute=ss_address, observed_data=[od3, ea4]
        )

    def test_stix21_bundle_with_email_address_observables(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_email_address_observables()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, address1, address2 = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        email_address1, display_name, email_address2 = attributes
        self._assert_multiple_equal(
            email_address1.type, email_address2.type, 'email'
        )

        self.assertEqual(
            email_address1.uuid, uuid5(
                UUIDv4, f'{address1.id} - email - {address1.value}'
            )
        )
        self.assertEqual(email_address1.value, address1.value)

        self.assertEqual(display_name.type, 'email-dst-display-name')
        self.assertEqual(
            display_name.uuid, uuid5(
                UUIDv4,
                f'{address1.id} - {display_name.type} - {address1.display_name}'
            )
        )
        self.assertEqual(display_name.value, address1.display_name)

        self.assertEqual(email_address2.uuid, address2.id.split('--')[1])
        self.assertEqual(email_address2.value, address2.value)
        self._populate_ext_observable_documentation(
            attribute=email_address2, observable=address2
        )

    def test_stix21_bundle_with_email_message_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_email_message_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, message, ea1, ea2, ea3, artifact, _file = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        email_object, artifact_object, file_object = misp_objects

        self._check_email_object(email_object, observed_data, message, ea1, ea2, ea3)
        email_references = email_object.references
        self.assertEqual(len(email_references), 2)
        artifact_reference, file_reference = email_references
        self.assertEqual(artifact_reference.referenced_uuid, artifact_object.uuid)
        self.assertEqual(artifact_reference.relationship_type, 'contains')
        self.assertEqual(file_reference.referenced_uuid, file_object.uuid)
        self.assertEqual(file_reference.relationship_type, 'contains')

        self._check_email_artifact_object(artifact_object, observed_data, artifact)
        self._check_email_file_object(file_object, observed_data, _file)
        self._populate_ext_observed_data_documentation(
            misp_object=email_object,
            observed_data=[observed_data, message, ea1, ea2, ea3, artifact, _file]
        )

    def test_stix21_bundle_with_email_message_observables(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_email_message_observables()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, message, ea1, ea2, ea3, artifact, _file = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        email_object, artifact_object, file_object = misp_objects

        self.assertEqual(email_object.name, 'email')
        message_id = message.id
        self.assertEqual(email_object.uuid, message_id.split('--')[1])
        self._check_email_object_fields(
            email_object, message, ea1, ea2, ea3, message_id,
            f'{message_id} - {ea1.id}', f'{message_id} - {ea2.id}',
            f'{message_id} - {ea3.id}'
        )
        email_references = email_object.references
        self.assertEqual(len(email_references), 2)
        artifact_reference, file_reference = email_references
        self.assertEqual(artifact_reference.referenced_uuid, artifact_object.uuid)
        self.assertEqual(artifact_reference.relationship_type, 'contains')
        self.assertEqual(file_reference.referenced_uuid, file_object.uuid)
        self.assertEqual(file_reference.relationship_type, 'contains')

        self.assertEqual(artifact_object.name, 'artifact')
        self.assertEqual(artifact_object.uuid, artifact.id.split('--')[1])
        self._check_email_artifact_object_fields(artifact_object, artifact)

        self.assertEqual(file_object.name, 'file')
        self.assertEqual(file_object.uuid, _file.id.split('--')[1])
        self._check_email_file_object_fields(file_object, _file)
        self._populate_ext_observable_documentation(
            misp_object=email_object, observable=message
        )

    def test_stix21_bundle_with_file_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_file_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, od3, file1, directory, artifact, file2, file3 = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 10)
        file_object1, directory_object, artifact_object, archive, file_object2, pe_object, *sections = misp_objects

        self._check_file_object(file_object1, od1, file1, od2.id)

        self.assertEqual(directory_object.name, 'directory')
        self._check_misp_object_fields(directory_object, od1, directory.id, od2.id)
        self.assertEqual(len(directory_object.attributes), 1)
        path_attribute = directory_object.attributes[0]
        self.assertEqual(path_attribute.type, 'text')
        self.assertEqual(path_attribute.object_relation, 'path')
        self.assertEqual(path_attribute.value, directory.path)
        self.assertEqual(
            path_attribute.uuid,
            uuid5(UUIDv4, f'{directory.id} - path - {path_attribute.value}')
        )

        self._check_content_ref_object(artifact_object, od1, artifact)
        self._check_file_object_references(file_object1, directory_object, artifact_object)

        self._check_archive_file_object(archive, od2, file2)
        self._check_archive_object_references(archive, file_object1, directory_object)

        self._check_file_and_pe_objects(od3, file3, file_object2, pe_object, *sections)
        self._populate_ext_observed_data_documentation(
            misp_object=file_object1, observed_data=[od1, file1, directory, artifact]
        )

    def test_stix21_bundle_with_file_archive_dangling_content(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_file_archive_dangling_content()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        _, grouping, archive, contained = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(
            self.parser.misp_event, grouping
        )
        self.assertEqual(len(misp_objects), 2)
        archive_object, contained_object = misp_objects
        self._assert_multiple_equal(
            archive_object.name, contained_object.name, 'file'
        )
        self.assertEqual(archive_object.uuid, archive.id.split('--')[1])
        self.assertEqual(contained_object.uuid, contained.id.split('--')[1])
        self.assertEqual(len(archive_object.references), 1)
        reference = archive_object.references[0]
        self.assertEqual(reference.referenced_uuid, contained_object.uuid)
        self.assertEqual(reference.relationship_type, 'contains')
        self._check_missing_observable_object_error(
            archive.extensions['archive-ext'].contains_refs[0], archive.id
        )

    def test_stix21_bundle_with_file_observables(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_file_observables()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, file1, directory, artifact, file2, file3 = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 10)
        file_object1, directory_object, artifact_object, archive, file_object2, pe_object, *sections = misp_objects
        self._assert_multiple_equal(
            file_object1.name, archive.name, file_object2.name, 'file'
        )

        self.assertEqual(file_object1.uuid, file1.id.split('--')[1])
        self._check_file_fields(file_object1, file1)

        self.assertEqual(directory_object.name, 'directory')
        self.assertEqual(directory_object.uuid, directory.id.split('--')[1])
        self.assertEqual(len(directory_object.attributes), 1)
        path_attribute = directory_object.attributes[0]
        self.assertEqual(path_attribute.type, 'text')
        self.assertEqual(path_attribute.object_relation, 'path')
        self.assertEqual(path_attribute.value, directory.path)
        self.assertEqual(
            path_attribute.uuid,
            uuid5(UUIDv4, f'{directory.id} - path - {path_attribute.value}')
        )

        self.assertEqual(artifact_object.name, 'artifact')
        self.assertEqual(artifact_object.uuid, artifact.id.split('--')[1])
        self._check_content_ref_fields(artifact_object, artifact)
        self._check_file_object_references(file_object1, directory_object, artifact_object)

        self.assertEqual(archive.uuid, file2.id.split('--')[1])
        self.assertEqual(archive.comment, file2.extensions['archive-ext'].comment)
        self._check_archive_file_fields(archive, file2)
        self._check_archive_object_references(archive, file_object1, directory_object)

        self.assertEqual(file_object2.uuid, file3.id.split('--')[1])
        self._check_file_with_pe_fields(file_object2, file3)
        file_reference = file_object2.references[0]
        self.assertEqual(file_reference.referenced_uuid, pe_object.uuid)
        self.assertEqual(file_reference.relationship_type, 'includes')

        self.assertEqual(pe_object.name, 'pe')
        object_id = f'{file3.id} - windows-pebinary-ext'
        self.assertEqual(pe_object.uuid, uuid5(UUIDv4, object_id))
        extension = file3.extensions['windows-pebinary-ext']
        self._check_pe_fields(pe_object, extension, object_id)

        self.assertEqual(len(pe_object.references), len(sections))
        for reference, section in zip(pe_object.references, sections):
            self.assertEqual(reference.referenced_uuid, section.uuid)
            self.assertEqual(reference.relationship_type, 'includes')
        for index, section in enumerate(sections):
            self.assertEqual(section.name, 'pe-section')
            section_id = f'{object_id} - sections - {index}'
            self.assertEqual(section.uuid, uuid5(UUIDv4, section_id))
            self._check_pe_section_fields(
                section, extension.sections[index], section_id
            )
        self._populate_ext_observable_documentation(
            misp_object=file_object1, observable=file1
        )

    def test_stix21_bundle_with_file_object_with_unmapped_hashes(self):
        # A hash name outside the vocabulary is valid STIX: the file and its
        # PE section keep it beside their other hashes
        bundle = TestExternalSTIX21Bundles.get_bundle_with_file_object_with_unmapped_hashes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        _, grouping, _, observable = bundle.objects
        file_object, pe_object, section, *_ = self._check_misp_event_features_from_grouping(
            self.parser.misp_event, grouping
        )
        self.assertEqual(
            (file_object.name, pe_object.name, section.name),
            ('file', 'pe', 'pe-section')
        )
        extension = observable.extensions['windows-pebinary-ext']
        self._check_unmapped_hashes(
            (file_object, section),
            (observable.hashes, extension.sections[0].hashes),
            observable.id, self.parser.warnings
        )
        self.assertEqual(dict(self.parser.errors), {})

    def test_stix21_bundle_with_identity_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_identity_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, identity = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(event, grouping)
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

    def test_stix21_bundle_with_malware_analysis_object(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_malware_analysis_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, malware_analysis = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_content), 1)
        misp_object = misp_content[0]
        self.assertEqual(misp_object.name, 'malware-analysis')
        self.assertEqual(misp_object.uuid, malware_analysis.id.split('--')[1])
        attributes = {
            attribute.object_relation: attribute.value
            for attribute in misp_object.attributes
        }
        self.assertEqual(attributes['product'], malware_analysis.product)
        self.assertEqual(attributes['version'], malware_analysis.version)
        self.assertEqual(attributes['result'], malware_analysis.result)
        self.assertEqual(attributes['module'], malware_analysis.modules[0])
        self._populate_ext_sdo_documentation(
            misp_object=misp_object, stix_object=malware_analysis,
            source='Malware Analysis'
        )

    def test_stix21_bundle_with_location_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_geolocation_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, location = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_content), 1)
        misp_object = misp_content[0]
        self.assertEqual(misp_object.name, 'geolocation')
        self.assertEqual(misp_object.uuid, location.id.split('--')[1])
        attributes = {
            attribute.object_relation: attribute.value
            for attribute in misp_object.attributes
        }
        self.assertEqual(attributes['city'], location.city)
        self.assertEqual(attributes['countrycode'], location.country)
        self.assertEqual(attributes['address'], location.street_address)
        self.assertEqual(attributes['zipcode'], location.postal_code)
        self.assertEqual(float(attributes['latitude']), location.latitude)
        self.assertEqual(float(attributes['longitude']), location.longitude)
        self.assertEqual(
            float(attributes['accuracy-radius']), location.precision / 1000
        )
        self._populate_ext_sdo_documentation(
            misp_object=misp_object, stix_object=location, source='Location'
        )

    def test_stix21_bundle_with_sector_galaxy(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_sector_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, identity = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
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

    def test_stix21_bundle_with_ip_address_attributes(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_ip_address_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, address_1, address_2, address_3 = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        m_ip1, m_ip2, s_ip = attributes
        self._check_generic_attribute(od1, address_1, m_ip1, 'ip-dst')
        self._check_generic_attribute(od1, address_2, m_ip2, 'ip-dst')
        self._check_generic_attribute(od2, address_3, s_ip, 'ip-dst')
        self._populate_ext_observed_data_documentation(
            attribute=s_ip, observed_data=[od2, address_3]
        )

    def test_stix21_bundle_with_ip_address_observables(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_ip_address_observables()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, address_1, address_2 = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        ip_address1, ip_address2 = attributes
        self._assert_multiple_equal(ip_address1.type, ip_address2.type, 'ip-dst')

        self.assertEqual(ip_address1.uuid, address_2.id.split('--')[1])
        self.assertEqual(ip_address1.value, address_2.value)

        self.assertEqual(ip_address2.uuid, address_1.id.split('--')[1])
        self.assertEqual(ip_address2.value, address_1.value)
        self._populate_ext_observable_documentation(
            attribute=ip_address2, observable=address_1
        )

    def test_stix21_bundle_with_mac_address_attributes(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_mac_address_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, address_1, address_2, address_3 = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        m_mac1, m_mac2, s_mac = attributes
        self._check_generic_attribute(od1, address_1, m_mac1, 'mac-address')
        self._check_generic_attribute(od1, address_2, m_mac2, 'mac-address')
        self._check_generic_attribute(od2, address_3, s_mac, 'mac-address')
        self._populate_ext_observed_data_documentation(
            attribute=s_mac, observed_data=[od2, address_3]
        )

    def test_stix21_bundle_with_mac_address_observables(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_mac_address_observable()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, address = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 1)
        mac_address = attributes[0]
        self.assertEqual(mac_address.type, 'mac-address')
        self.assertEqual(mac_address.uuid, address.id.split('--')[1])
        self.assertEqual(mac_address.value, address.value)
        self._populate_ext_observable_documentation(
            attribute=mac_address, observable=address
        )

    def test_stix21_bundle_with_mutex_attributes(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_mutex_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, mutex_1, mutex_2, mutex_3 = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        m_mutex1, m_mutex2, s_mutex = attributes
        self._check_generic_attribute(od1, mutex_1, m_mutex1, 'mutex', 'name')
        self._check_generic_attribute(od1, mutex_2, m_mutex2, 'mutex', 'name')
        self._check_generic_attribute(od2, mutex_3, s_mutex, 'mutex', 'name')
        self._populate_ext_observed_data_documentation(
            attribute=s_mutex, observed_data=[od2, mutex_3]
        )

    def test_stix21_bundle_with_mutex_observable(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_mutex_observable()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, mutex = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 1)
        mutex_attribute = attributes[0]
        self.assertEqual(mutex_attribute.type, 'mutex')
        self.assertEqual(mutex_attribute.uuid, mutex.id.split('--')[1])
        self.assertEqual(mutex_attribute.value, mutex.name)
        self._populate_ext_observable_documentation(
            attribute=mutex_attribute, observable=mutex
        )

    def test_stix21_bundle_with_network_socket_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_network_socket_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(dict(self.parser.errors), {})
        event = self.parser.misp_event
        _, grouping, observed_data, src_ip, dst_ip, network_traffic = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 1)
        misp_object = misp_objects[0]
        self.assertEqual(misp_object.name, 'network-socket')
        self._check_misp_object_fields(
            misp_object, observed_data, network_traffic.id
        )
        self._check_network_socket_observable_attributes(
            misp_object.attributes, network_traffic, src_ip, dst_ip
        )
        self._populate_ext_observed_data_documentation(
            misp_object=misp_object,
            observed_data=[observed_data, network_traffic, src_ip, dst_ip]
        )

    def test_stix21_bundle_with_network_socket_observables(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_network_socket_observables()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(dict(self.parser.errors), {})
        event = self.parser.misp_event
        _, grouping, src_ip, dst_ip, network_traffic = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 1)
        misp_object = misp_objects[0]
        self.assertEqual(misp_object.name, 'network-socket')
        self.assertEqual(misp_object.uuid, network_traffic.id.split('--')[1])
        self._check_network_socket_observable_attributes(
            misp_object.attributes, network_traffic, src_ip, dst_ip
        )
        self._populate_ext_observable_documentation(
            misp_object=misp_object, observable=network_traffic
        )

    def test_stix21_bundle_with_network_traffic_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_network_traffic_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, ip1, ip2, ip3, nt1, nt2, ip4, ip5, nt3, nt4, artifact = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 5)
        nt_object1, nt_object2, nt_object3, artifact_object, nt_object4 = misp_objects

        self._check_network_traffic_object_with_packet_sizes(
            nt_object1, od1, nt1, ip1, ip2, 8
        )
        self.assertEqual(len(nt_object1.references), 1)
        encapsulates1 = nt_object1.references[0]
        self.assertEqual(encapsulates1.referenced_uuid, nt_object2.uuid)

        self._check_network_traffic_object_with_packet_counts(
            nt_object2, od1, nt2, ip1, ip3, 9
        )
        self.assertEqual(len(nt_object2.references), 1)
        encapsulated1 = nt_object2.references[0]
        self.assertEqual(encapsulated1.referenced_uuid, nt_object1.uuid)

        self._check_network_traffic_object_with_packet_sizes(
            nt_object3, od2, nt3, ip2, ip4, 9
        )
        self.assertEqual(len(nt_object3.references), 2)
        payload_ref, encapsulates2 = nt_object3.references
        self.assertEqual(encapsulates2.referenced_uuid, nt_object4.uuid)
        self.assertEqual(payload_ref.referenced_uuid, artifact_object.uuid)
        self.assertEqual(payload_ref.relationship_type, 'source-sent')

        self._check_misp_object_fields(artifact_object, od2, artifact.id)
        self._check_payload_object_fields(artifact_object, artifact)

        self._check_network_traffic_object_with_packet_counts(
            nt_object4, od2, nt4, ip4, ip5, 10
        )
        self.assertEqual(len(nt_object4.references), 2)
        payload_ref, encapsulated2 = nt_object4.references
        self.assertEqual(encapsulated2.referenced_uuid, nt_object3.uuid)
        self.assertEqual(payload_ref.referenced_uuid, artifact_object.uuid)
        self.assertEqual(payload_ref.relationship_type, 'destination-sent')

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
            misp_object=nt_object1,
            observed_data=[od1, nt1, ip1, ip2]
        )

    def test_stix21_bundle_with_network_traffic_dangling_source(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_network_traffic_dangling_source()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        _, grouping, network_traffic, ip_address, artifact = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(
            self.parser.misp_event, grouping
        )
        self.assertEqual(len(misp_objects), 2)
        network_object, artifact_object = misp_objects
        self.assertEqual(network_object.name, 'network-traffic')
        dst_ip = network_object.attributes[-1]
        self.assertEqual(dst_ip.object_relation, 'dst_ip')
        self.assertEqual(dst_ip.value, ip_address.value)
        self.assertNotIn(
            'src_ip',
            (attribute.object_relation for attribute in network_object.attributes)
        )
        self.assertEqual(artifact_object.name, 'artifact')
        self.assertEqual(artifact_object.uuid, artifact.id.split('--')[1])
        self.assertEqual(len(network_object.references), 1)
        reference = network_object.references[0]
        self.assertEqual(reference.referenced_uuid, artifact_object.uuid)
        self.assertEqual(reference.relationship_type, 'source-sent')
        self._check_missing_observable_object_error(
            network_traffic.src_ref, network_traffic.id
        )

    def test_stix21_bundle_with_network_traffic_observables(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_network_traffic_observables()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, ip1, ip2, ip3, nt1, nt2, artifact = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        nt_object1, artifact_object, nt_object2 = misp_objects
        self._assert_multiple_equal(nt_object1.name, nt_object2.name, 'network-traffic')

        self.assertEqual(nt_object1.uuid, nt1.id.split('--')[1])
        self._check_network_traffic_packet_sizes(
            nt_object1, nt1, ip1, ip2, 9
        )
        self.assertEqual(len(nt_object1.references), 2)
        payload_ref, encapsulates2 = nt_object1.references
        self.assertEqual(encapsulates2.referenced_uuid, nt_object2.uuid)
        self.assertEqual(encapsulates2.relationship_type, 'encapsulates')
        self.assertEqual(payload_ref.referenced_uuid, artifact_object.uuid)
        self.assertEqual(payload_ref.relationship_type, 'source-sent')

        self.assertEqual(artifact_object.uuid, artifact.id.split('--')[1])
        self._check_payload_object_fields(artifact_object, artifact)

        self._check_network_traffic_packet_counts(
            nt_object2, nt2, ip2, ip3, 10
        )
        self.assertEqual(len(nt_object2.references), 2)
        payload_ref, encapsulated2 = nt_object2.references
        self.assertEqual(encapsulated2.referenced_uuid, nt_object1.uuid)
        self.assertEqual(encapsulated2.relationship_type, 'encapsulated-by')
        self.assertEqual(payload_ref.referenced_uuid, artifact_object.uuid)
        self.assertEqual(payload_ref.relationship_type, 'destination-sent')
        self._populate_ext_observable_documentation(
            misp_object=nt_object1, observable=nt1
        )

    def test_stix21_bundle_with_network_traffic_mac_address_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_network_traffic_mac_address_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(dict(self.parser.errors), {})
        event = self.parser.misp_event
        _, grouping, observed_data, src_mac, dst_mac, network_traffic = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 1)
        misp_object = misp_objects[0]
        self.assertEqual(misp_object.name, 'network-traffic')
        self._check_misp_object_fields(
            misp_object, observed_data, network_traffic.id
        )
        self.assertEqual(
            [
                (attribute.type, attribute.object_relation, attribute.value)
                for attribute in misp_object.attributes
            ],
            [
                ('text', 'protocol', 'TCP'),
                ('mac-address', 'src_mac', '00:2b:a0:4f:cc:7e'),
                ('mac-address', 'dst_mac', '00:2b:a0:4f:cc:7f')
            ]
        )
        object_id = network_traffic.id
        prefixes = (
            object_id, f'{object_id} - {src_mac.id}',
            f'{object_id} - {dst_mac.id}'
        )
        for attribute, prefix in zip(misp_object.attributes, prefixes):
            self.assertFalse(attribute.to_ids)
            self.assertEqual(
                attribute.uuid,
                uuid5(
                    UUIDv4,
                    f'{prefix} - {attribute.object_relation} - {attribute.value}'
                )
            )

    def _check_sigma_indicator_object(self, misp_object, indicator):
        self.assertEqual(misp_object.name, 'sigma')
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        pattern_attr, comment_attr, name_attr, ref_attr = misp_object.attributes
        self.assertEqual(pattern_attr.type, 'sigma')
        self.assertEqual(pattern_attr.object_relation, 'sigma')
        self.assertEqual(pattern_attr.value, indicator.pattern)
        self.assertEqual(comment_attr.type, 'comment')
        self.assertEqual(comment_attr.object_relation, 'comment')
        self.assertEqual(comment_attr.value, indicator.description)
        self.assertEqual(name_attr.type, 'text')
        self.assertEqual(name_attr.object_relation, 'sigma-rule-name')
        self.assertEqual(name_attr.value, indicator.name)
        self.assertEqual(ref_attr.type, 'link')
        self.assertEqual(ref_attr.object_relation, 'reference')
        self.assertEqual(ref_attr.value, indicator.external_references[0].url)
        self._check_patterning_attribute_uuids(misp_object, indicator)

    def _check_suricata_indicator_object(self, misp_object, indicator):
        self.assertEqual(misp_object.name, 'suricata')
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        pattern_attr, comment_attr, ref_attr = misp_object.attributes
        self.assertEqual(pattern_attr.type, 'suricata')
        self.assertEqual(pattern_attr.object_relation, 'suricata')
        self.assertEqual(pattern_attr.value, indicator.pattern)
        self.assertEqual(comment_attr.type, 'comment')
        self.assertEqual(comment_attr.object_relation, 'comment')
        self.assertEqual(comment_attr.value, indicator.description)
        self.assertEqual(ref_attr.type, 'link')
        self.assertEqual(ref_attr.object_relation, 'ref')
        self.assertEqual(ref_attr.value, indicator.external_references[0].url)
        self._check_patterning_attribute_uuids(misp_object, indicator)

    def _check_yara_indicator_object(self, misp_object, indicator):
        self.assertEqual(misp_object.name, 'yara')
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        pattern_attr, comment_attr, name_attr = misp_object.attributes
        self.assertEqual(pattern_attr.type, 'yara')
        self.assertEqual(pattern_attr.object_relation, 'yara')
        self.assertEqual(pattern_attr.value, indicator.pattern)
        self.assertEqual(comment_attr.type, 'comment')
        self.assertEqual(comment_attr.object_relation, 'comment')
        self.assertEqual(comment_attr.value, indicator.description)
        self.assertEqual(name_attr.type, 'text')
        self.assertEqual(name_attr.object_relation, 'yara-rule-name')
        self.assertEqual(name_attr.value, indicator.name)
        self._check_patterning_attribute_uuids(misp_object, indicator)

    def _check_patterning_attribute_uuids(self, misp_object, indicator):
        for attribute in misp_object.attributes:
            self._check_object_attribute_uuid(attribute, indicator.id)
            self.assertEqual(
                attribute.to_ids,
                attribute.type in ('sigma', 'suricata', 'yara')
            )

    def test_stix21_bundle_with_patterning_language_indicators(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_patterning_language_indicators()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, sigma_ind, snort_ind, suricata_ind, yara_ind = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 4)
        sigma_obj, suricata_obj, yara_obj, snort_attr = misp_content
        self._check_sigma_indicator_object(sigma_obj, sigma_ind)
        self._check_suricata_indicator_object(suricata_obj, suricata_ind)
        self._check_yara_indicator_object(yara_obj, yara_ind)
        self.assertEqual(snort_attr.type, 'snort')
        self.assertEqual(snort_attr.uuid, snort_ind.id.split('--')[1])
        self.assertEqual(snort_attr.value, snort_ind.pattern)
        self.assertEqual(snort_attr.comment, snort_ind.description)
        self.assertEqual(snort_attr.timestamp, snort_ind.modified)

    def test_stix21_bundle_with_process_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_process_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, process1, process2, file1, process3, file2, process4 = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 6)
        multiple, image1, parent, child, image2, single = misp_objects
        self._assert_multiple_equal(
            multiple.name, parent.name, child.name, single.name, 'process'
        )
        self._assert_multiple_equal(image1.name, image2.name, 'file')

        self._check_misp_object_fields(multiple, od1, process1.id)
        self._check_process_multiple_fields(multiple, process1)

        self._check_misp_object_fields(image1, od1, file2.id)
        self._check_process_image_reference_fields(image1, file2)

        self._check_misp_object_fields(parent, od1, process2.id)
        self._check_process_parent_fields(parent, process2)

        self._check_misp_object_fields(child, od1, process3.id)
        self._check_process_child_fields(child, process3)

        self._check_misp_object_fields(image2, od1, file1.id)
        self._check_process_image_reference_fields(image2, file1)

        self._check_misp_object_fields(single, od2, process4.id)
        self._check_process_single_fields(single, process4)

        self._check_process_object_references(multiple, parent, child, image1, image2)
        self._populate_ext_observed_data_documentation(
            misp_object=single, observed_data=[od2, process4]
        )

    def test_stix21_bundle_with_process_observables(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_process_observables()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, process1, process2, file1, process3, file2 = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 5)
        process, image1, parent, image2, child = misp_objects
        self._assert_multiple_equal(
            process.name, parent.name, child.name, 'process'
        )
        self._assert_multiple_equal(image1.name, image2.name, 'file')

        self.assertEqual(process.uuid, process1.id.split('--')[1])
        self._check_process_multiple_fields(process, process1)

        self.assertEqual(image1.uuid, file2.id.split('--')[1])
        self._check_process_image_reference_fields(image1, file2)

        self.assertEqual(parent.uuid, process2.id.split('--')[1])
        self._check_process_parent_fields(parent, process2)

        self.assertEqual(child.uuid, process3.id.split('--')[1])
        self._check_process_child_fields(child, process3)

        self.assertEqual(image2.uuid, file1.id.split('--')[1])
        self._check_process_image_reference_fields(image2, file1)

        self._check_process_object_references(process, parent, child, image1, image2)
        self._populate_ext_observable_documentation(
            misp_object=process, observable=process1
        )

    def test_stix21_bundle_with_registry_key_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_registry_key_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, key1, key2, key3, user = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 6)
        multiple1, multiple2, value1, value2, creator_user, single = misp_objects

        self._check_registry_key_object(multiple1, od1, key1)
        self._check_registry_key_object(multiple2, od1, key2, value1, value2)
        self._check_registry_key_object(single, od2, key3)

        self.assertEqual(creator_user.uuid, user.id.split('--')[1])
        self.assertEqual(creator_user.name, 'user-account')
        self.assertEqual(
            creator_user.comment,
            f'Observed Data ID: {od1.id} - Observed Data ID: {od2.id}'
        )
        self.assertEqual(creator_user.timestamp, od1.modified)
        self._assert_multiple_equal(
            creator_user.first_seen, od1.first_observed, od2.first_observed
        )
        self._check_creator_user_fields(creator_user, user, user.id)

        self._check_registry_key_references(
            creator_user, multiple2, single, value1.uuid, value2.uuid
        )
        self._populate_ext_observed_data_documentation(
            misp_object=single, observed_data=[od2, key3]
        )

    def test_stix21_bundle_with_registry_key_observables(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_registry_key_observables()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, key1, key2, key3, user = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 6)
        regkey1, regkey2, value1, value2, creator_user, regkey3 = misp_objects
        self._assert_multiple_equal(
            regkey1.name, regkey2.name, regkey3.name, 'registry-key'
        )
        self._assert_multiple_equal(
            value1.name, value2.name, 'registry-key-value'
        )

        self.assertEqual(regkey1.uuid, key1.id.split('--')[1])
        modified = self._check_registry_key_with_values_fields(regkey1, key1)
        self.assertEqual(modified.value, key1.modified_time)

        self.assertEqual(regkey2.uuid, key2.id.split('--')[1])
        modified = self._check_registry_key_fields(regkey2, key2)
        self.assertEqual(modified.value, key2.modified_time)

        value1_id = f'{key2.id} - values - 0'
        self.assertEqual(value1.uuid, uuid5(UUIDv4, value1_id))
        self._check_registry_key_value_fields(value1, key2['values'][0], value1_id)

        value2_id = f'{key2.id} - values - 1'
        self.assertEqual(value2.uuid, uuid5(UUIDv4, value2_id))
        self._check_registry_key_value_fields(value2, key2['values'][1], value2_id)

        self.assertEqual(creator_user.uuid, user.id.split('--')[1])
        self.assertEqual(creator_user.name, 'user-account')
        self._check_creator_user_fields(creator_user, user, user.id)

        self.assertEqual(regkey3.uuid, key3.id.split('--')[1])
        modified = self._check_registry_key_with_values_fields(regkey3, key3)
        self.assertEqual(modified.value, key3.modified_time)

        self._check_registry_key_references(
            creator_user, regkey2, regkey3, value1.uuid, value2.uuid
        )
        self._populate_ext_observable_documentation(
            misp_object=regkey3, observable=key3
        )

    def test_stix21_bundle_with_software_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_software_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, software1, software2, software3 = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects

        self._check_software_object(multiple1, od1, software1)
        self._check_software_object(multiple2, od1, software2)

        self.assertEqual(single.name, 'software')
        self._check_misp_object_fields(single, od2, software3.id)
        self._check_software_with_swid_fields(single, software3)
        self._populate_ext_observed_data_documentation(
            misp_object=single, observed_data=[od2, software3]
        )

    def test_stix21_bundle_with_software_observables(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_software_observables()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, software1, software2 = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 2)
        software_object1, software_object2 = misp_objects
        self._assert_multiple_equal(
            software_object1.name, software_object2.name, 'software'
        )

        self.assertEqual(software_object1.uuid, software1.id.split('--')[1])
        self._check_software_fields(software_object1, software1)

        self.assertEqual(software_object2.uuid, software2.id.split('--')[1])
        self._check_software_with_swid_fields(software_object2, software2)
        self._populate_ext_observable_documentation(
            misp_object=software_object1, observable=software1
        )

    def test_stix21_bundle_with_url_attributes(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_url_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, url_1, url_2, url_3 = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        m_url1, m_url2, s_url = attributes
        self._check_generic_attribute(od1, url_1, m_url1, 'url')
        self._check_generic_attribute(od1, url_2, m_url2, 'url')
        self._check_generic_attribute(od2, url_3, s_url, 'url')
        self._populate_ext_observed_data_documentation(
            attribute=s_url, observed_data=[od2, url_3]
        )

    def test_stix21_bundle_with_url_observable(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_url_observable()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, url = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 1)
        url_attribute = attributes[0]
        self.assertEqual(url_attribute.type, 'url')
        self.assertEqual(url_attribute.uuid, url.id.split('--')[1])
        self.assertEqual(url_attribute.value, url.value)
        self._populate_ext_observable_documentation(
            attribute=url_attribute, observable=url
        )

    def test_stix21_bundle_with_user_account_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_user_account_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, user1, user2, user3 = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects
        self._assert_multiple_equal(
            multiple1.name, multiple2.name, single.name, 'user-account'
        )

        self._check_misp_object_fields(multiple1, od1, user1.id)
        self._check_user_account_object(multiple1, user1)

        self._check_misp_object_fields(multiple2, od1, user2.id)
        self._check_user_account_twitter_fields(multiple2, user2)

        self._check_misp_object_fields(single, od2, user3.id)
        self.assertEqual(len(single.attributes), 11)
        self._check_user_account_fields(single.attributes[:7], user3)
        self._check_user_account_extension_fields(
            single.attributes[7:], user3.extensions['unix-account-ext'],
            user3.id
        )
        self._populate_ext_observed_data_documentation(
            misp_object=single, observed_data=[od2, user3]
        )

    def test_stix21_bundle_with_user_account_observables(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_user_account_observables()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, user1, user2, user3 = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        user_account1, user_account2, user_account3 = misp_objects
        self._assert_multiple_equal(
            user_account1.name, user_account2.name,
            user_account3.name, 'user-account'
        )

        self.assertEqual(user_account1.uuid, user1.id.split('--')[1])
        self._check_user_account_object(user_account1, user1)

        self.assertEqual(user_account2.uuid, user2.id.split('--')[1])
        self._check_user_account_twitter_fields(user_account2, user2)

        self.assertEqual(user_account3.uuid, user3.id.split('--')[1])
        self.assertEqual(len(user_account3.attributes), 11)
        self._check_user_account_fields(user_account3.attributes[:7], user3)
        self._check_user_account_extension_fields(
            user_account3.attributes[7:], user3.extensions['unix-account-ext'],
            user3.id
        )
        self._populate_ext_observable_documentation(
            misp_object=user_account1, observable=user1
        )

    def test_stix21_bundle_with_wrapped_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_wrapped_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *stix_objects, observed_data = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(event, grouping)
        for misp_object in misp_content:
            self.assertEqual(misp_object.timestamp, observed_data.modified)
            self.assertEqual(misp_object.first_seen, observed_data.first_observed)
            self.assertEqual(misp_object.last_seen, observed_data.last_observed)
        self._check_wrapped_observable_objects(stix_objects, misp_content)

    def test_stix21_bundle_with_wrapped_observables(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_wrapped_observables()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *stix_objects = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(event, grouping)
        self._check_wrapped_observable_objects(stix_objects, misp_content)

    def test_stix21_bundle_with_x509_objects(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_x509_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, cert1, cert2, cert3 = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects
        self._check_x509_object(multiple1, od1, cert3)
        self._check_x509_object(multiple2, od1, cert1)
        self._check_x509_object(single, od2, cert2)
        self._populate_ext_observed_data_documentation(
            misp_object=single, observed_data=[od2, cert2]
        )

    def test_stix21_bundle_with_x509_observable(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_x509_observable()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, certificate = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 1)
        x509_object = misp_objects[0]
        self.assertEqual(x509_object.name, 'x509')
        self.assertEqual(x509_object.uuid, certificate.id.split('--')[1])
        self._check_x509_fields(x509_object, certificate)
        self._populate_ext_observable_documentation(
            misp_object=x509_object, observable=certificate
        )

    ############################################################################
    #                    OBSERVED DATA WITH INDICATOR TESTS                    #
    ############################################################################

    def _check_indicator_ids_attribute(self, attribute, observed_data, identifier):
        self.assertTrue(attribute.to_ids)
        self.assertEqual(attribute.uuid, uuid5(UUIDv4, identifier))
        self.assertEqual(attribute.timestamp, observed_data.modified)

    def _check_wrapped_observable_objects_and_indicators(self, misp_content, stix_objects, indicators):
        (artifact1, artifact2, artifact3,
         AS1, AS2, AS3, AS4,
         directory1, directory2, directory3,
         domain1, domain2, domain3,
         domain4, ipv4_1, ipv6_1, domain5,
         email_addr1, email_addr2, email_addr3, email_addr4,
         email_message, email_addr5, email_addr6, email_addr7, artifact4, file1,
         file2, directory4, artifact5, file3, file4,
         ipv4_2, ipv6_2, ipv4_3,
         mac1, mac2, mac3,
         mutex1, mutex2, mutex3,
         ipv4_4, ipv4_5, ipv4_6, nt1, nt2, ipv4_7, ipv4_8, nt3, nt4, artifact6,
         process1, process2, file5, process3, file6, process4,
         regkey1, regkey2, regkey3, user1,
         software1, software2, software3,
         url1, url2, url3,
         user_account2, user_account3, user_account4,
         x509_cert1, x509_cert2, x509_cert3) = stix_objects
        (ntObj1, ntObj2, ntObj3, artifactObj1, ntObj4,
         emailObj, artifactObj2, fileObj1,
         processObj1, fileObj2, processObj2, procOrFile1, procOrFile2, processObj4,
         fileObj4, directoryObj1, artifactObj3, fileObj5, fileObj6, *PEs,
         regkeyObj1, regkeyObj2, valueObj1, valueObj2, userObj1, regkeyObj3,
         artifactObj4, artifactObj5, artifactObj6,
         asn1, asn2,
         directoryObj2, directoryObj3, directoryObj4,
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
        (artifact_indicator, AS_indicator, directory_indicator, domain_indicator,
         domain_ip_indicator, email_addr_indicator, email_indicator, file_indicator,
         ip_indicator, mac_indicator, mutex_indicator, network_traffic_indicator, process_indicator, regkey_indicator, software_indicator, url_indicator,
         user_indicator, x509_indicator) = indicators

        ########################################################################
        #                       NETWORK TRAFFIC OBJECTS.                       #
        ########################################################################
        self._assert_multiple_equal(
            ntObj1.name, ntObj2.name, ntObj3.name, ntObj4.name,
            'network-traffic'
        )
        self.assertEqual(ntObj1.uuid, nt1.id.split('--')[1])
        self._check_wrapped_network_traffic_object(
            ntObj1, nt1.id, ipv4_4.id, ipv4_5.id, 8,
            (ntObj2.uuid, 'encapsulates')
        )
        self.assertEqual(ntObj2.uuid, nt2.id.split('--')[1])
        self._check_wrapped_network_traffic_object(
            ntObj2, nt2.id, ipv4_4.id, ipv4_6.id, 9,
            (ntObj1.uuid, 'encapsulated-by'),
            indicator=network_traffic_indicator
        )
        self.assertEqual(ntObj3.uuid, nt3.id.split('--')[1])
        self._check_wrapped_network_traffic_object(
            ntObj3, nt3.id, ipv4_5.id, ipv4_7.id, 9,
            (artifactObj1.uuid, 'source-sent'), (ntObj4.uuid, 'encapsulates')
        )
        self.assertEqual(ntObj4.uuid, nt4.id.split('--')[1])
        self._check_wrapped_network_traffic_object(
            ntObj4, nt4.id, ipv4_7.id, ipv4_8.id, 10,
            (artifactObj1.uuid, 'destination-sent'),
            (ntObj3.uuid, 'encapsulated-by'),
            indicator=network_traffic_indicator
        )
        self.assertEqual(artifactObj1.name, 'artifact')
        self.assertEqual(artifactObj1.uuid, artifact6.id.split('--')[1])
        self._check_attributes_fields(
            'artifact', artifact6.id, *artifactObj1.attributes,
            indicator=artifact_indicator
        )

        ########################################################################
        #                          EMAIL MESSAGE OBJECT.                       #
        ########################################################################
        self.assertEqual(emailObj.name, 'email')
        self.assertEqual(emailObj.uuid, email_message.id.split('--')[1])
        received_header_ip, from_dn = self._check_wrapped_email_object(
            emailObj, email_message.id, email_addr5.id, email_addr6.id,
            email_addr7.id, artifactObj2.uuid, fileObj1.uuid,
            indicator=email_indicator
        )
        self._check_wrapped_attribute(
            received_header_ip, email_message.id,
            indicator_id=domain_ip_indicator.id
        )
        self._check_wrapped_attribute(
            from_dn, f'{email_message.id} - {email_addr5.id}'
        )
        self.assertEqual(artifactObj2.name, 'artifact')
        self.assertEqual(artifactObj2.uuid, artifact4.id.split('--')[1])
        self.assertEqual(len(artifactObj2.attributes), 3)
        payload_bin, *artifactObj2_attributes = artifactObj2.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{artifact4.id} - payload_bin - {payload_data}')
        )
        self._check_wrapped_attributes(artifact4.id, *artifactObj2_attributes)
        self.assertEqual(fileObj1.name, 'file')
        self.assertEqual(fileObj1.uuid, file1.id.split('--')[1])
        self._check_wrapped_attributes(file1.id, *fileObj1.attributes)

        ########################################################################
        #                            PROCESS OBJECTS.                          #
        ########################################################################
        self._assert_multiple_equal(
            processObj1.name, processObj2.name, processObj4.name, 'process'
        )
        self.assertEqual(fileObj2.name, 'file')
        self.assertEqual(processObj1.uuid, process1.id.split('--')[1])
        self.assertEqual(len(processObj1.attributes), 3)
        self._check_attributes_fields(
            'process', process1.id, *processObj1.attributes,
            indicator=process_indicator
        )
        self.assertEqual(len(processObj1.references), 3)
        file_ref, parent_ref, child_ref = processObj1.references
        self.assertEqual(file_ref.relationship_type, 'executes')
        self.assertEqual(parent_ref.relationship_type, 'child-of')
        self.assertEqual(child_ref.relationship_type, 'parent-of')
        self.assertEqual(child_ref.referenced_uuid, process3.id.split('--')[1])
        self._assert_multiple_equal(
            file_ref.referenced_uuid, fileObj2.uuid, file6.id.split('--')[1]
        )
        self.assertEqual(len(fileObj2.attributes), 4)
        self._check_wrapped_attributes(file6.id, *fileObj2.attributes)
        self._assert_multiple_equal(
            parent_ref.referenced_uuid, processObj2.uuid,
            process2.id.split('--')[1]
        )
        self.assertEqual(len(processObj2.attributes), 6)
        self._check_wrapped_attributes(process2.id, *processObj2.attributes)
        self.assertEqual(len(processObj2.references), 1)
        binary_ref = processObj2.references[0]
        self.assertEqual(binary_ref.relationship_type, 'executes')
        file5_id = file5.id.split('--')[1]
        self.assertEqual(binary_ref.referenced_uuid, file5_id)
        process3_id = process3.id.split('--')[1]
        for misp_object in (procOrFile1, procOrFile2):
            if misp_object.uuid == file5_id:
                self.assertEqual(misp_object.name, 'file')
                self.assertEqual(len(misp_object.attributes), 4)
                self._check_wrapped_attributes(
                    file5.id, *misp_object.attributes
                )
                continue
            if misp_object.uuid == process3_id:
                self.assertEqual(misp_object.name, 'process')
                self.assertEqual(len(misp_object.attributes), 2)
                self._check_wrapped_attributes(
                    process3.id, *misp_object.attributes
                )
                continue
            self.fail(f'Unexpected process of file MISP Object with id {misp_object.uuid}')
        self.assertEqual(processObj4.uuid, process4.id.split('--')[1])
        self.assertEqual(len(processObj4.attributes), 3)
        self._check_wrapped_attributes(process4.id, *processObj4.attributes)

        ########################################################################
        #                             FILE OBJECTS                             #
        ########################################################################
        self._assert_multiple_equal(
            fileObj4.name, fileObj5.name, fileObj6.name, 'file'
        )
        self.assertEqual(len(fileObj4.attributes), 6)
        self._check_attributes_fields(
            'file', file2.id, *fileObj4.attributes, indicator=file_indicator
        )
        self.assertEqual(len(fileObj4.references), 1)
        parent_ref = fileObj4.references[0]
        self.assertEqual(parent_ref.relationship_type, 'contained-in')
        self.assertEqual(directoryObj1.name, 'directory')
        self.assertEqual(len(directoryObj1.attributes), 1)
        self._check_wrapped_attributes(directory4.id, *directoryObj1.attributes)
        self.assertEqual(artifactObj3.name, 'artifact')
        self.assertEqual(artifactObj3.uuid, artifact5.id.split('--')[1])
        self.assertEqual(len(artifactObj3.attributes), 5)
        payload_bin, *artifactObj3_attributes = artifactObj3.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{artifact5.id} - payload_bin - {payload_data}')
        )
        self._check_wrapped_attributes(artifact5.id, *artifactObj3_attributes)
        self.assertEqual(len(artifactObj3.references), 1)
        content_ref = artifactObj3.references[0]
        self.assertEqual(content_ref.relationship_type, 'content-of')
        self.assertEqual(fileObj5.uuid, file3.id.split('--')[1])
        self.assertEqual(len(fileObj5.attributes), 3)
        self._check_wrapped_attributes(file3.id, *fileObj5.attributes)
        self.assertEqual(len(fileObj5.references), 2)
        contains_file_ref, contains_directory_ref = fileObj5.references
        self._assert_multiple_equal(
            contains_file_ref.relationship_type,
            contains_directory_ref.relationship_type,
            'contains'
        )
        self._assert_multiple_equal(
            content_ref.referenced_uuid, contains_file_ref.referenced_uuid,
            fileObj4.uuid, file2.id.split('--')[1]
        )
        self._assert_multiple_equal(
            parent_ref.referenced_uuid, contains_directory_ref.referenced_uuid,
            directoryObj1.uuid, directory4.id.split('--')[1]
        )
        self.assertEqual(fileObj6.uuid, file4.id.split('--')[1])
        self.assertEqual(len(fileObj6.attributes), 7)
        self._check_attributes_fields(
            'file', file4.id, *fileObj6.attributes, indicator=file_indicator
        )
        self.assertEqual(len(fileObj6.references), 1)
        pe_ref = fileObj6.references[0]
        self.assertEqual(pe_ref.relationship_type, 'includes')
        pe_object, *section_objects = PEs
        self.assertEqual(pe_object.name, 'pe')
        pe_id = f'{file4.id} - windows-pebinary-ext'
        self._assert_multiple_equal(
            pe_ref.referenced_uuid, pe_object.uuid, uuid5(UUIDv4, pe_id)
        )
        self.assertEqual(len(pe_object.attributes), 3)
        self._check_wrapped_attributes(pe_id, *pe_object.attributes)
        for section_ref, section in zip(pe_object.references, enumerate(section_objects)):
            index, section_object = section
            object_id = f'{pe_id} - sections - {index}'
            self.assertEqual(section_ref.relationship_type, 'includes')
            self._assert_multiple_equal(
                section_ref.referenced_uuid, section_object.uuid,
                uuid5(UUIDv4, f'{pe_id} - sections - {index}')
            )
            self.assertEqual(section_object.name, 'pe-section')
            self.assertEqual(len(section_object.attributes), 4)
            self._check_wrapped_attributes(object_id, *section_object.attributes)

        ########################################################################
        #                         REGISTRY KEY OBJECTS                         #
        ########################################################################
        self._assert_multiple_equal(
            regkeyObj1.name, regkeyObj2.name, regkeyObj3.name, 'registry-key'
        )
        self._assert_multiple_equal(
            valueObj1.name, valueObj2.name, 'registry-key-value'
        )
        self.assertEqual(regkeyObj1.uuid, regkey1.id.split('--')[1])
        self.assertEqual(len(regkeyObj1.attributes), 5)
        self._check_wrapped_attributes(regkey1.id, *regkeyObj1.attributes)
        self.assertEqual(len(regkeyObj2.attributes), 2)
        self._check_attributes_fields(
            'windows-registry-key', regkey2.id, *regkeyObj2.attributes,
            indicator=regkey_indicator
        )
        self.assertEqual(len(regkeyObj2.references), 2)
        for value_ref, value in zip(regkeyObj2.references, enumerate((valueObj1, valueObj2))):
            self.assertEqual(value_ref.relationship_type, 'contains')
            index, value_object = value
            value_id = f'{regkey2.id} - values - {index}'
            self._assert_multiple_equal(
                value_ref.referenced_uuid, value_object.uuid,
                uuid5(UUIDv4, value_id)
            )
            self.assertEqual(len(value_object.attributes), 3)
            self._check_wrapped_attributes(value_id, *value_object.attributes)
        self.assertEqual(userObj1.name, 'user-account')
        self.assertEqual(userObj1.uuid, user1.id.split('--')[1])
        self.assertEqual(len(userObj1.attributes), 4)
        self._check_wrapped_attributes(user1.id, *userObj1.attributes)
        self.assertEqual(len(userObj1.references), 2)
        creates1_ref, creates2_ref = userObj1.references
        self._assert_multiple_equal(
            creates1_ref.relationship_type, creates2_ref.relationship_type,
            'creates'
        )
        self._assert_multiple_equal(
            creates1_ref.referenced_uuid, regkeyObj2.uuid,
            regkey2.id.split('--')[1]
        )
        self._assert_multiple_equal(
            creates2_ref.referenced_uuid, regkeyObj3.uuid,
            regkey3.id.split('--')[1]
        )
        self.assertEqual(len(regkeyObj3.attributes), 5)
        self._check_wrapped_attributes(regkey3.id, *regkeyObj3.attributes)

        ########################################################################
        #                           ARTIFACT OBJECTS                           #
        ########################################################################
        self._assert_multiple_equal(
            artifactObj4.name, artifactObj5.name, artifactObj6.name, 'artifact'
        )
        self.assertEqual(artifactObj4.uuid, artifact1.id.split('--')[1])
        self.assertEqual(len(artifactObj4.attributes), 6)
        payload_bin, *artifactObj4_attributes = artifactObj4.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{artifact1.id} - payload_bin - {payload_data}')
        )
        self._check_wrapped_attributes(artifact1.id, *artifactObj4_attributes)
        self.assertEqual(artifactObj5.uuid, artifact2.id.split('--')[1])
        self._check_attributes_fields(
            'artifact', artifact2.id, *artifactObj5.attributes,
            indicator=artifact_indicator
        )
        self.assertEqual(artifactObj6.uuid, artifact3.id.split('--')[1])
        self.assertEqual(len(artifactObj6.attributes), 6)
        payload_bin, *artifactObj6_attributes = artifactObj6.attributes
        payload_data = self._get_data_value(payload_bin.data)
        self.assertEqual(
            payload_bin.uuid,
            uuid5(UUIDv4, f'{artifact3.id} - payload_bin - {payload_data}')
        )
        self._check_wrapped_attributes(artifact3.id, *artifactObj6_attributes)


        ########################################################################
        #                      AUTONOMOUS SYSTEM OBJECTS.                      #
        ########################################################################
        self._assert_multiple_equal(asn1.name, asn2.name, 'asn')
        self.assertEqual(asn1.uuid, AS1.id.split('--')[1])
        self._check_wrapped_attributes(AS1.id, *asn1.attributes)
        self.assertEqual(asn2.uuid, AS3.id.split('--')[1])
        self._check_as_fields(asn2, AS3, indicator=AS_indicator)

        ########################################################################
        #                          DIRECTORY OBJECTS.                          #
        ########################################################################
        self._assert_multiple_equal(
            directoryObj2.name, directoryObj3.name,
            directoryObj4.name, 'directory'
        )
        self.assertEqual(directoryObj2.uuid, directory1.id.split('--')[1])
        self.assertEqual(len(directoryObj2.attributes), 5)
        self._check_wrapped_attributes(directory1.id, *directoryObj2.attributes)
        self.assertEqual(directoryObj3.uuid, directory2.id.split('--')[1])
        self.assertEqual(len(directoryObj3.attributes), 5)
        self._check_attributes_fields(
            'directory', directory2.id, *directoryObj3.attributes,
            indicator=directory_indicator
        )
        self.assertEqual(directoryObj4.uuid, directory3.id.split('--')[1])
        self.assertEqual(len(directoryObj4.attributes), 5)
        self._check_wrapped_attributes(directory3.id, *directoryObj4.attributes)

        ########################################################################
        #                          DOMAIN-IP OBJECTS.                          #
        ########################################################################
        self._assert_multiple_equal(
            domainIpObj1.name, domainIpObj2.name, 'domain-ip'
        )
        self.assertEqual(domainIpObj1.uuid, domain4.id.split('--')[1])
        self._check_domain_ip_fields(
            domainIpObj1, domain4, ipv4_1, ipv6_1, domain4.id,
            f'{domain4.id} - {ipv4_1.id}', f'{domain4.id} - {ipv6_1.id}',
            indicator=domain_ip_indicator
        )
        self.assertEqual(domainIpObj1.references, [])
        self.assertEqual(domainIpObj2.uuid, domain5.id.split('--')[1])
        self.assertEqual(len(domainIpObj2.attributes), 1)
        domainAttribute2 = domainIpObj2.attributes[0]
        self.assertEqual(
            domainAttribute2.uuid,
            uuid5(UUIDv4, f'{domain5.id} - domain - {domain5.value}')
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
        self.assertEqual(softwareObj1.uuid, software1.id.split('--')[1])
        self.assertEqual(len(softwareObj1.attributes), 4)
        self._check_wrapped_attributes(software1.id, *softwareObj1.attributes)
        self.assertEqual(softwareObj2.uuid, software2.id.split('--')[1])
        self.assertEqual(len(softwareObj2.attributes), 4)
        self._check_attributes_fields(
            'software', software2.id, *softwareObj2.attributes,
            indicator=software_indicator
        )
        self.assertEqual(softwareObj3.uuid, software3.id.split('--')[1])
        self.assertEqual(len(softwareObj3.attributes), 8)
        self._check_wrapped_attributes(software3.id, *softwareObj3.attributes)

        ########################################################################
        #                         USER-ACCOUNT OBJECTS                         #
        ########################################################################
        self._assert_multiple_equal(
            userObj2.name, userObj3.name, userObj4.name, 'user-account'
        )
        self.assertEqual(userObj2.uuid, user_account2.id.split('--')[1])
        self.assertEqual(len(userObj2.attributes), 11)
        self._check_attributes_fields(
            'email-addr', user_account2.id, *userObj2.attributes,
            indicator=email_addr_indicator
        )
        self.assertEqual(userObj3.uuid, user_account3.id.split('--')[1])
        self.assertEqual(len(userObj3.attributes), 4)
        self._check_attributes_fields(
            'user-account', user_account3.id, *userObj3.attributes,
            indicator=user_indicator
        )
        self.assertEqual(userObj4.uuid, user_account4.id.split('--')[1])
        self.assertEqual(len(userObj4.attributes), 11)
        self._check_attributes_fields(
            'email-addr', user_account4.id, *userObj4.attributes,
            indicator=email_addr_indicator
        )

        ########################################################################
        #                             X509 OBJECTS                             #
        ########################################################################
        self._assert_multiple_equal(
            x509Obj1.name, x509Obj2.name, x509Obj3.name, 'x509'
        )
        self.assertEqual(x509Obj1.uuid, x509_cert1.id.split('--')[1])
        self.assertEqual(len(x509Obj1.attributes), 14)
        self._check_wrapped_attributes(x509_cert1.id, *x509Obj1.attributes)
        self.assertEqual(x509Obj2.uuid, x509_cert2.id.split('--')[1])
        self.assertEqual(len(x509Obj2.attributes), 14)
        self._check_wrapped_attributes(x509_cert2.id, *x509Obj2.attributes)
        self.assertEqual(x509Obj3.uuid, x509_cert3.id.split('--')[1])
        self.assertEqual(len(x509Obj3.attributes), 14)
        self._check_attributes_fields(
            'x509-certificate', x509_cert3.id, *x509Obj3.attributes,
            indicator=x509_indicator
        )

        ########################################################################
        #                     AUTONOMOUS SYSTEM ATTRIBUTES                     #
        ########################################################################
        self._assert_multiple_equal(asAttr1.type, asAttr2.type, 'AS')
        self.assertFalse(asAttr1.to_ids)
        self.assertEqual(asAttr1.uuid, AS2.id.split('--')[1])
        self.assertFalse(asAttr2.to_ids)
        self.assertEqual(asAttr2.uuid, AS4.id.split('--')[1])

        ########################################################################
        #                          DOMAIN ATTRIBUTES.                          #
        ########################################################################
        self._assert_multiple_equal(
            domainAttr1.type, domainAttr2.type, domainAttr3.type, 'domain'
        )
        self.assertFalse(domainAttr1.to_ids)
        self.assertEqual(domainAttr1.uuid, domain1.id.split('--')[1])
        self.assertFalse(domainAttr2.to_ids)
        self.assertEqual(domainAttr2.uuid, domain2.id.split('--')[1])
        self.assertTrue(domainAttr3.to_ids)
        self.assertEqual(
            domainAttr3.uuid,
            uuid5(UUIDv4, f'{domain_indicator.id} - {domain3.id}')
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
        self.assertFalse(emailAttr1.to_ids)
        self.assertEqual(
            emailAttr1.uuid,
            uuid5(
                UUIDv4, ' - '.join((email_addr1.id, 'email', email_addr1.value))
            )
        )
        self.assertFalse(dnAttr1.to_ids)
        self.assertEqual(
            dnAttr1.uuid,
            uuid5(
                UUIDv4, ' - '.join(
                    (
                        email_addr1.id, 'email-dst-display-name',
                        email_addr1.display_name
                    )
                )
            )
        )
        self.assertFalse(emailAttr2.to_ids)
        self.assertEqual(emailAttr2.uuid, email_addr2.id.split('--')[1])
        self.assertTrue(emailAttr3.to_ids)
        self.assertEqual(
            emailAttr3.uuid,
            uuid5(
                UUIDv4, ' - '.join(
                    (
                        email_addr_indicator.id, email_addr3.id,
                        'email', email_addr3.value
                    )
                )
            )
        )
        self.assertTrue(dnAttr2.to_ids)
        self.assertEqual(
            dnAttr2.uuid,
            uuid5(
                UUIDv4, ' - '.join(
                    (
                        email_addr_indicator.id, email_addr3.id,
                        'email-dst-display-name', email_addr3.display_name
                    )
                )
            )
        )
        self.assertFalse(emailAttr4.to_ids)
        self.assertEqual(emailAttr4.uuid, email_addr4.id.split('--')[1])

        ########################################################################
        #                            IP ATTRIBUTES.                            #
        ########################################################################
        self._assert_multiple_equal(
            ipAttr1.type, ipAttr2.type, ipAttr3.type, 'ip-dst'
        )
        self.assertFalse(ipAttr1.to_ids)
        self.assertEqual(ipAttr1.uuid, ipv4_2.id.split('--')[1])
        self.assertTrue(ipAttr2.to_ids)
        self.assertEqual(ipAttr2.uuid, uuid5(UUIDv4, f'{ip_indicator.id} - {ipv4_3.id}'))
        self.assertFalse(ipAttr3.to_ids)
        self.assertEqual(ipAttr3.uuid, ipv6_2.id.split('--')[1])

        ########################################################################
        #                            MAC ATTRIBUTES                            #
        ########################################################################
        self._assert_multiple_equal(
            macAttr1.type, macAttr2.type, macAttr3.type, 'mac-address'
        )
        self.assertFalse(macAttr1.to_ids)
        self.assertEqual(macAttr1.uuid, mac1.id.split('--')[1])
        self.assertFalse(macAttr2.to_ids)
        self.assertEqual(macAttr2.uuid, mac2.id.split('--')[1])
        self.assertTrue(macAttr3.to_ids)
        self.assertEqual(
            macAttr3.uuid, uuid5(UUIDv4, f'{mac_indicator.id} - {mac3.id}')
        )

        ########################################################################
        #                           MUTEX ATTRIBUTES                           #
        ########################################################################
        self._assert_multiple_equal(
            mutexAttr1.type, mutexAttr2.type, mutexAttr3.type, 'mutex'
        )
        self.assertFalse(mutexAttr1.to_ids)
        self.assertEqual(mutexAttr1.uuid, mutex1.id.split('--')[1])
        self.assertFalse(mutexAttr2.to_ids)
        self.assertEqual(mutexAttr2.uuid, mutex2.id.split('--')[1])
        self.assertTrue(mutexAttr3.to_ids)
        self.assertEqual(
            mutexAttr3.uuid,
            uuid5(UUIDv4, f'{mutex_indicator.id} - {mutex3.id}')
        )

        ########################################################################
        #                            URL ATTRIBUTES                            #
        ########################################################################
        self._assert_multiple_equal(
            urlAttr1.type, urlAttr2.type, urlAttr3.type, 'url'
        )
        self.assertFalse(urlAttr1.to_ids)
        self.assertEqual(urlAttr1.uuid, url1.id.split('--')[1])
        self.assertFalse(urlAttr2.to_ids)
        self.assertEqual(urlAttr2.uuid, url2.id.split('--')[1])
        self.assertTrue(urlAttr3.to_ids)
        self.assertEqual(
            urlAttr3.uuid, uuid5(UUIDv4, f'{url_indicator.id} - {url3.id}')
        )

    def test_stix21_bundle_with_artifact_objects_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_artifact_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, artifact1, artifact2, artifact3, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects

        self._check_artifact_object(multiple1, od1, artifact1)

        self.assertEqual(multiple2.name, 'artifact')
        self._check_misp_object_fields(multiple2, od1, artifact2.id)
        self._check_artifact_with_url_fields(
            multiple2, artifact2, artifact2.id, indicator=indicator
        )

        self._check_artifact_object(single, od2, artifact3)

    def test_stix21_bundle_with_artifact_observables_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_artifact_observables_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, artifact1, artifact2, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 2)
        misp_object1, misp_object2 = misp_objects
        self._assert_multiple_equal(misp_object1.name, misp_object2.name, 'artifact')

        self.assertEqual(misp_object1.uuid, artifact1.id.split('--')[1])
        self._check_artifact_with_url_fields(misp_object1, artifact1, artifact1.id, indicator=indicator)

        self.assertEqual(misp_object2.uuid, artifact2.id.split('--')[1])
        self._check_artifact_fields(misp_object2, artifact2, artifact2.id)

    def test_stix21_bundle_with_as_objects_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_as_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, od3, as1, as2, as3, as4, indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_content), 4)
        m_object, s_object, m_attribute, s_attribute = misp_content
        self._check_as_object(m_object, od1, as1)
        self._check_as_object(s_object, od2, as3, indicator=indicator)
        self._check_as_attribute(m_attribute, od1, as2)
        self._check_as_attribute(s_attribute, od3, as4)

    def test_stix21_bundle_with_as_observables_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_as_observables_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, as1, as2, indicator = bundle.objects
        misp_object, attribute = self._check_misp_event_features_from_grouping(event, grouping)

        self.assertEqual(misp_object.name, 'asn')
        self.assertEqual(misp_object.uuid, as1.id.split('--')[1])
        self._check_as_fields(misp_object, as1, indicator=indicator)

        self.assertEqual(attribute.uuid, as2.id.split('--')[1])
        self.assertEqual(attribute.type, 'AS')
        self.assertEqual(attribute.value, f'AS{as2.number}')

    def test_stix21_bundle_with_directory_objects_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_directory_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, directory1, directory2, directory3, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        referenced_directory, directory, single_directory = misp_objects

        self._check_directory_object(referenced_directory, od1, directory2, indicator=indicator)
        self._check_directory_object(directory, od1, directory1)
        self._check_directory_object(single_directory, od2, directory3)

        reference1 = directory.references[0]
        self._assert_multiple_equal(
            reference1.referenced_uuid, referenced_directory.uuid,
            directory2.id.split('--')[1]
        )
        self.assertEqual(reference1.relationship_type, 'contains')

        reference2 = referenced_directory.references[0]
        self._assert_multiple_equal(
            reference2.referenced_uuid, single_directory.uuid,
            directory3.id.split('--')[1]
        )
        self.assertEqual(reference2.relationship_type, 'contains')

    def test_stix21_bundle_with_directory_observables_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_directory_observables_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, directory1, directory2, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 2)
        misp_object1, misp_object2 = misp_objects
        self._assert_multiple_equal(misp_object1.name, misp_object2.name, 'directory')

        self.assertEqual(misp_object1.uuid, directory1.id.split('--')[1])
        self._check_directory_fields(misp_object1, directory1, indicator=indicator)
        reference = misp_object1.references[0]
        self.assertEqual(reference.relationship_type, 'contains')
        self._assert_multiple_equal(
            reference.referenced_uuid, misp_object2.uuid,
            directory2.id.split('--')[1]
        )
        self._check_directory_fields(misp_object2, directory2)

    def test_stix21_bundle_with_domain_attributes_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_attributes_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, domain_1, domain_2, domain_3, indicator = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        m_domain1, m_domain2, s_domain = attributes
        self._check_generic_attribute(od1, domain_1, m_domain1, 'domain')
        self._check_generic_attribute(od1, domain_2, m_domain2, "domain")
        self._check_indicator_ids_attribute(
            s_domain, od2, f'{indicator.id} - {domain_3.id}'
        )
        self.assertEqual(m_domain1.type, 'domain')
        self.assertEqual(m_domain1.value, domain_1.value)

    def test_stix21_bundle_with_domain_observable_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_observable_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, domain, indicator = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 1)
        attribute = attributes[0]
        self.assertTrue(attribute.to_ids)
        self.assertEqual(
            attribute.uuid, uuid5(UUIDv4, f'{indicator.id} - {domain.id}')
        )
        self.assertEqual(attribute.type, 'domain')
        self.assertEqual(attribute.value, domain.value)

    def test_stix21_bundle_with_domain_ip_objects_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_ip_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, domain1, ipv4, ipv6, domain2, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 2)
        domain_object, domain_ip_object = misp_objects
        self._assert_multiple_equal(
            domain_object.name, domain_ip_object.name, 'domain-ip'
        )

        self._check_misp_object_fields(domain_object, od1, domain2.id)
        self.assertEqual(len(domain_object.attributes), 1)
        domain_attribute = domain_object.attributes[0]
        self._assert_multiple_equal(
            domain_attribute.type, domain_attribute.object_relation, 'domain'
        )
        self.assertEqual(domain_attribute.value, domain2.value)
        self.assertEqual(
            domain_attribute.uuid,
            uuid5(UUIDv4, f'{domain2.id} - domain - {domain2.value}')
        )

        self.assertEqual(len(domain_object.references), 1)
        reference = domain_object.references[0]
        self.assertEqual(reference.referenced_uuid, domain_ip_object.uuid)
        self.assertEqual(reference.relationship_type, 'alias-of')

        self._check_misp_object_fields(domain_ip_object, od2, domain1.id)
        self._check_domain_ip_fields(
            domain_ip_object, domain1, ipv4, ipv6,
            domain1.id, f'{domain1.id} - {ipv4.id}',
            f'{domain1.id} - {ipv6.id}', indicator=indicator
        )

    def test_stix21_bundle_with_domain_ip_observables_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_ip_observables_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, domain1, ipv4, ipv6, domain2, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 2)
        domain_ip_object, domain_object = misp_objects
        self._assert_multiple_equal(
            domain_ip_object.name, domain_object.name, 'domain-ip'
        )

        self.assertEqual(domain_ip_object.uuid, domain1.id.split('--')[1])
        self._check_domain_ip_fields(
            domain_ip_object, domain1, ipv4, ipv6,
            domain1.id, f'{domain1.id} - {ipv4.id}',
            f'{domain1.id} - {ipv6.id}', indicator=indicator
        )

        self.assertEqual(domain_object.uuid, domain2.id.split('--')[1])
        self.assertEqual(len(domain_object.attributes), 1)
        domain_attribute = domain_object.attributes[0]
        self._assert_multiple_equal(
            domain_attribute.type, domain_attribute.object_relation, 'domain'
        )
        self.assertEqual(domain_attribute.value, domain2.value)
        self.assertEqual(
            domain_attribute.uuid,
            uuid5(UUIDv4, f'{domain2.id} - domain - {domain2.value}')
        )

        self.assertEqual(len(domain_object.references), 1)
        reference = domain_object.references[0]
        self.assertEqual(reference.referenced_uuid, domain_ip_object.uuid)
        self.assertEqual(reference.relationship_type, 'alias-of')

    def test_stix21_bundle_with_email_address_attributes_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_email_address_attributes_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, od3, ea1, ea2, ea3, ea4, indicator = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 6)
        mm_address, mm_display_name, ms_address, sm_address, sm_display_name, ss_address = attributes
        self._check_email_address_attribute_with_display_name(
            od1, mm_address, mm_display_name, ea1
        )
        identifier = f'{indicator.id} - {ea3.id}'
        self._check_indicator_ids_attribute(
            sm_address, od2,
            f'{identifier} - email - {sm_address.value}'
        )
        self.assertEqual(sm_address.type, 'email')
        self.assertEqual(sm_address.value, ea3.value)
        self._check_indicator_ids_attribute(
            sm_display_name, od2,
            f'{identifier} - email-dst-display-name - {sm_display_name.value}'
        )
        self.assertEqual(sm_display_name.type, 'email-dst-display-name')
        self.assertEqual(sm_display_name.value, ea3.display_name)
        self._check_email_address_attribute(od1, ms_address, ea2)
        self._check_email_address_attribute(od3, ss_address, ea4)

    def test_stix21_bundle_with_email_address_observables_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_email_address_observables_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, address1, address2, indicator = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        email_address1, display_name, email_address2 = attributes
        self._assert_multiple_equal(email_address1.type, email_address2.type, "email")
        self.assertTrue(email_address1.to_ids)
        self.assertEqual(
            email_address1.uuid,
            uuid5(
                UUIDv4,
                f'{indicator.id} - {address1.id} - email - {address1.value}'
            )
        )
        self.assertEqual(email_address1.value, address1.value)
        self.assertTrue(display_name.to_ids)
        self.assertEqual(display_name.type, "email-dst-display-name")
        self.assertEqual(
            display_name.uuid,
            uuid5(
                UUIDv4, ' - '.join(
                    (
                        indicator.id, address1.id, display_name.type,
                        address1.display_name
                    )
                )
            ),
        )
        self.assertEqual(display_name.value, address1.display_name)
        self.assertFalse(email_address2.to_ids)
        self.assertEqual(email_address2.uuid, address2.id.split("--")[1])
        self.assertEqual(email_address2.value, address2.value)

    def test_stix21_bundle_with_email_message_objects_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_email_message_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, message, ea1, ea2, ea3, artifact, _file, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        email_object, artifact_object, file_object = misp_objects

        self._check_email_object(
            email_object, observed_data, message, ea1, ea2, ea3,
            indicator=indicator
        )
        email_references = email_object.references
        self.assertEqual(len(email_references), 2)
        artifact_reference, file_reference = email_references
        self.assertEqual(artifact_reference.referenced_uuid, artifact_object.uuid)
        self.assertEqual(artifact_reference.relationship_type, 'contains')
        self.assertEqual(file_reference.referenced_uuid, file_object.uuid)
        self.assertEqual(file_reference.relationship_type, 'contains')

        self._check_email_artifact_object(artifact_object, observed_data, artifact)
        self._check_email_file_object(file_object, observed_data, _file)

    def test_stix21_bundle_with_email_message_objects_and_body_indicator(self):
        # Regression test: an indicator whose pattern only matches the
        # email-message body_multipart value must flag the resulting
        # `email-body` attribute as `to_ids` with an indicator comment,
        # instead of always being dropped to `to_ids = False`.
        bundle = TestExternalSTIX21Bundles.get_bundle_with_email_message_objects_and_body_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, message, *_, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        email_object = misp_objects[0]
        self.assertEqual(email_object.name, 'email')
        body = email_object.attributes[-1]
        self.assertEqual(body.type, 'email-body')
        self.assertEqual(body.object_relation, 'email-body')
        self.assertEqual(body.value, message.body_multipart[0].body)
        self.assertTrue(body.to_ids)
        self.assertEqual(body.comment, f'Indicator ID: {indicator.id}')

    def test_stix21_bundle_with_email_message_observables_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_email_message_observables_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, message, ea1, ea2, ea3, artifact, _file, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        email_object, artifact_object, file_object = misp_objects

        self.assertEqual(email_object.name, 'email')
        message_id = message.id
        self.assertEqual(email_object.uuid, message_id.split('--')[1])
        self._check_email_object_fields(
            email_object, message, ea1, ea2, ea3, message_id,
            f'{message_id} - {ea1.id}', f'{message_id} - {ea2.id}',
            f'{message_id} - {ea3.id}', indicator=indicator
        )
        email_references = email_object.references
        self.assertEqual(len(email_references), 2)
        artifact_reference, file_reference = email_references
        self.assertEqual(artifact_reference.referenced_uuid, artifact_object.uuid)
        self.assertEqual(artifact_reference.relationship_type, 'contains')
        self.assertEqual(file_reference.referenced_uuid, file_object.uuid)
        self.assertEqual(file_reference.relationship_type, 'contains')

        self.assertEqual(artifact_object.name, 'artifact')
        self.assertEqual(artifact_object.uuid, artifact.id.split('--')[1])
        self._check_email_artifact_object_fields(artifact_object, artifact)

        self.assertEqual(file_object.name, 'file')
        self.assertEqual(file_object.uuid, _file.id.split('--')[1])
        self._check_email_file_object_fields(file_object, _file)

    def test_stix21_bundle_with_file_objects_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_file_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, od3, file1, directory, artifact, file2, file3, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 10)
        file_object1, directory_object, artifact_object, archive, file_object2, pe_object, *sections = misp_objects

        self._check_file_object(file_object1, od1, file1, od2.id, indicator=indicator)

        self.assertEqual(directory_object.name, 'directory')
        self._check_misp_object_fields(directory_object, od1, directory.id, od2.id)
        self.assertEqual(len(directory_object.attributes), 1)
        path_attribute = directory_object.attributes[0]
        self.assertEqual(path_attribute.type, 'text')
        self.assertEqual(path_attribute.object_relation, 'path')
        self.assertEqual(path_attribute.value, directory.path)
        self.assertEqual(
            path_attribute.uuid,
            uuid5(UUIDv4, f'{directory.id} - path - {path_attribute.value}')
        )

        self._check_content_ref_object(artifact_object, od1, artifact)
        self._check_file_object_references(file_object1, directory_object, artifact_object)

        self._check_archive_file_object(archive, od2, file2)
        self._check_archive_object_references(archive, file_object1, directory_object)

        self._check_file_and_pe_objects(od3, file3, file_object2, pe_object, *sections)

    def test_stix21_bundle_with_file_observables_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_file_observables_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, file1, directory, artifact, file2, file3, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 10)
        file_object1, directory_object, artifact_object, archive, file_object2, pe_object, *sections = misp_objects
        self._assert_multiple_equal(
            file_object1.name, archive.name, file_object2.name, 'file'
        )

        self.assertEqual(file_object1.uuid, file1.id.split('--')[1])
        self._check_file_fields(file_object1, file1, indicator=indicator)

        self.assertEqual(directory_object.name, 'directory')
        self.assertEqual(directory_object.uuid, directory.id.split('--')[1])
        self.assertEqual(len(directory_object.attributes), 1)
        path_attribute = directory_object.attributes[0]
        self.assertEqual(path_attribute.type, 'text')
        self.assertEqual(path_attribute.object_relation, 'path')
        self.assertEqual(path_attribute.value, directory.path)
        self.assertEqual(
            path_attribute.uuid,
            uuid5(UUIDv4, f'{directory.id} - path - {path_attribute.value}')
        )

        self.assertEqual(artifact_object.name, 'artifact')
        self.assertEqual(artifact_object.uuid, artifact.id.split('--')[1])
        self._check_content_ref_fields(artifact_object, artifact)
        self._check_file_object_references(file_object1, directory_object, artifact_object)

        self.assertEqual(archive.uuid, file2.id.split('--')[1])
        self.assertEqual(archive.comment, file2.extensions['archive-ext'].comment)
        self._check_archive_file_fields(archive, file2)
        self._check_archive_object_references(archive, file_object1, directory_object)

        self.assertEqual(file_object2.uuid, file3.id.split('--')[1])
        self._check_file_with_pe_fields(file_object2, file3)
        file_reference = file_object2.references[0]
        self.assertEqual(file_reference.referenced_uuid, pe_object.uuid)
        self.assertEqual(file_reference.relationship_type, 'includes')

        self.assertEqual(pe_object.name, 'pe')
        object_id = f'{file3.id} - windows-pebinary-ext'
        self.assertEqual(pe_object.uuid, uuid5(UUIDv4, object_id))
        extension = file3.extensions['windows-pebinary-ext']
        self._check_pe_fields(pe_object, extension, object_id)

        self.assertEqual(len(pe_object.references), len(sections))
        for reference, section in zip(pe_object.references, sections):
            self.assertEqual(reference.referenced_uuid, section.uuid)
            self.assertEqual(reference.relationship_type, 'includes')
        for index, section in enumerate(sections):
            self.assertEqual(section.name, 'pe-section')
            section_id = f'{object_id} - sections - {index}'
            self.assertEqual(section.uuid, uuid5(UUIDv4, section_id))
            self._check_pe_section_fields(
                section, extension.sections[index], section_id
            )

    def test_stix21_bundle_with_ip_address_attributes_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_ip_address_attributes_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, address_1, address_2, address_3, indicator = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        m_ip1, m_ip2, s_ip = attributes
        self._check_generic_attribute(od1, address_1, m_ip1, "ip-dst")
        self._check_generic_attribute(od1, address_2, m_ip2, 'ip-dst')
        self._check_indicator_ids_attribute(s_ip, od2, f'{indicator.id} - {address_3.id}')
        self.assertEqual(s_ip.type, 'ip-dst')
        self.assertEqual(s_ip.value, address_3.value)

    def test_stix21_bundle_with_ip_address_observables_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_ip_address_observables_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, address_1, address_2, indicator = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        ip_address1, ip_address2 = attributes
        self._assert_multiple_equal(ip_address1.type, ip_address2.type, "ip-dst")
        self.assertTrue(ip_address1.to_ids)
        self.assertEqual(
            ip_address1.uuid, uuid5(UUIDv4, f'{indicator.id} - {address_2.id}')
        )
        self.assertEqual(ip_address1.value, address_2.value)
        self.assertFalse(ip_address2.to_ids)
        self.assertEqual(ip_address2.uuid, address_1.id.split("--")[1])
        self.assertEqual(ip_address2.value, address_1.value)

    def test_stix21_bundle_with_mac_address_attributes_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_mac_address_attributes_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, address_1, address_2, address_3, indicator = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        m_mac1, m_mac2, s_mac = attributes
        self._check_generic_attribute(od1, address_1, m_mac1, 'mac-address')
        self._check_generic_attribute(od1, address_2, m_mac2, 'mac-address')
        self._check_indicator_ids_attribute(
            s_mac, od2, f'{indicator.id} - {address_3.id}'
        )
        self.assertEqual(s_mac.type, 'mac-address')
        self.assertEqual(s_mac.value, address_3.value)

    def test_stix21_bundle_with_mac_address_observable_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_mac_address_observable_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, address, indicator = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 1)
        mac_address = attributes[0]
        self.assertEqual(mac_address.type, 'mac-address')
        self.assertTrue(mac_address.to_ids)
        self.assertEqual(
            mac_address.uuid, uuid5(UUIDv4, f'{indicator.id} - {address.id}')
        )
        self.assertEqual(mac_address.value, address.value)

    def test_stix21_bundle_with_mutex_attributes_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_mutex_attributes_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, mutex_1, mutex_2, mutex_3, indicator = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        m_mutex1, m_mutex2, s_mutex = attributes
        self._check_generic_attribute(od1, mutex_1, m_mutex1, 'mutex', 'name')
        self._check_generic_attribute(od1, mutex_2, m_mutex2, 'mutex', 'name')
        self._check_indicator_ids_attribute(
            s_mutex, od2, f'{indicator.id} - {mutex_3.id}'
        )
        self.assertEqual(m_mutex1.type, 'mutex')
        self.assertEqual(m_mutex1.value, mutex_1.name)

    def test_stix21_bundle_with_mutex_observable_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_mutex_observable_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, mutex, indicator = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 1)
        mutex_attribute = attributes[0]
        self.assertTrue(mutex_attribute.to_ids)
        self.assertEqual(mutex_attribute.type, 'mutex')
        self.assertEqual(
            mutex_attribute.uuid, uuid5(UUIDv4, f'{indicator.id} - {mutex.id}')
        )
        self.assertEqual(mutex_attribute.value, mutex.name)

    def test_stix21_bundle_with_network_traffic_objects_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_network_traffic_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, ip1, ip2, ip3, nt1, nt2, ip4, ip5, nt3, nt4, artifact, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 5)
        nt_object1, nt_object2, nt_object3, artifact_object, nt_object4 = misp_objects

        self._check_network_traffic_object_with_packet_sizes(
            nt_object1, od1, nt1, ip1, ip2, 8
        )
        self.assertEqual(len(nt_object1.references), 1)
        encapsulates1 = nt_object1.references[0]
        self.assertEqual(encapsulates1.referenced_uuid, nt_object2.uuid)

        self._check_network_traffic_object_with_packet_counts(
            nt_object2, od1, nt2, ip1, ip3, 9, indicator=indicator
        )
        self.assertEqual(len(nt_object2.references), 1)
        encapsulated1 = nt_object2.references[0]
        self.assertEqual(encapsulated1.referenced_uuid, nt_object1.uuid)

        self._check_network_traffic_object_with_packet_sizes(
            nt_object3, od2, nt3, ip2, ip4, 9
        )
        self.assertEqual(len(nt_object3.references), 2)
        payload_ref, encapsulates2 = nt_object3.references
        self.assertEqual(encapsulates2.referenced_uuid, nt_object4.uuid)
        self.assertEqual(payload_ref.referenced_uuid, artifact_object.uuid)
        self.assertEqual(payload_ref.relationship_type, 'source-sent')

        self._check_misp_object_fields(artifact_object, od2, artifact.id)
        self._check_payload_object_fields(artifact_object, artifact)

        self._check_network_traffic_object_with_packet_counts(
            nt_object4, od2, nt4, ip4, ip5, 10, indicator=indicator
        )
        self.assertEqual(len(nt_object4.references), 2)
        payload_ref, encapsulated2 = nt_object4.references
        self.assertEqual(encapsulated2.referenced_uuid, nt_object3.uuid)
        self.assertEqual(payload_ref.referenced_uuid, artifact_object.uuid)
        self.assertEqual(payload_ref.relationship_type, 'destination-sent')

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

    def test_stix21_bundle_with_network_traffic_observables_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_network_traffic_observables_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, ip1, ip2, ip3, nt1, nt2, artifact, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        nt_object1, artifact_object, nt_object2 = misp_objects
        self._assert_multiple_equal(nt_object1.name, nt_object2.name, "network-traffic")

        self.assertEqual(nt_object1.uuid, nt1.id.split("--")[1])
        self._check_network_traffic_packet_sizes(nt_object1, nt1, ip1, ip2, 9)
        self.assertEqual(len(nt_object1.references), 2)
        payload_ref, encapsulates2 = nt_object1.references
        self.assertEqual(encapsulates2.referenced_uuid, nt_object2.uuid)
        self.assertEqual(encapsulates2.relationship_type, "encapsulates")
        self.assertEqual(payload_ref.referenced_uuid, artifact_object.uuid)
        self.assertEqual(payload_ref.relationship_type, "source-sent")

        self.assertEqual(artifact_object.uuid, artifact.id.split("--")[1])
        self._check_payload_object_fields(artifact_object, artifact)

        self._check_network_traffic_packet_counts(
            nt_object2, nt2, ip2, ip3, 10, indicator=indicator
        )
        self.assertEqual(len(nt_object2.references), 2)
        payload_ref, encapsulated2 = nt_object2.references
        self.assertEqual(encapsulated2.referenced_uuid, nt_object1.uuid)
        self.assertEqual(encapsulated2.relationship_type, "encapsulated-by")
        self.assertEqual(payload_ref.referenced_uuid, artifact_object.uuid)
        self.assertEqual(payload_ref.relationship_type, "destination-sent")

    def test_stix21_bundle_with_process_objects_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_process_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, process1, process2, file1, process3, file2, process4, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 6)
        multiple, image1, parent, child, image2, single = misp_objects
        self._assert_multiple_equal(
            multiple.name, parent.name, child.name, single.name, 'process'
        )
        self._assert_multiple_equal(image1.name, image2.name, 'file')

        self._check_misp_object_fields(multiple, od1, process1.id)
        self._check_process_multiple_fields(
            multiple, process1, indicator=indicator
        )

        self._check_misp_object_fields(image1, od1, file2.id)
        self._check_process_image_reference_fields(image1, file2)

        self._check_misp_object_fields(parent, od1, process2.id)
        self._check_process_parent_fields(parent, process2)

        self._check_misp_object_fields(child, od1, process3.id)
        self._check_process_child_fields(child, process3)

        self._check_misp_object_fields(image2, od1, file1.id)
        self._check_process_image_reference_fields(image2, file1)

        self._check_misp_object_fields(single, od2, process4.id)
        self._check_process_single_fields(single, process4)

        self._check_process_object_references(multiple, parent, child, image1, image2)

    def test_stix21_bundle_with_process_observables_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_process_observables_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, process1, process2, file1, process3, file2, process4, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 6)
        process, image1, parent, image2, child, satan = misp_objects
        self._assert_multiple_equal(process.name, parent.name, child.name, "process")
        self._assert_multiple_equal(image1.name, image2.name, "file")

        self.assertEqual(process.uuid, process1.id.split("--")[1])
        self._check_process_multiple_fields(process, process1, indicator=indicator)

        self.assertEqual(image1.uuid, file2.id.split("--")[1])
        self._check_process_image_reference_fields(image1, file2)

        self.assertEqual(parent.uuid, process2.id.split("--")[1])
        self._check_process_parent_fields(parent, process2)

        self.assertEqual(child.uuid, process3.id.split("--")[1])
        self._check_process_child_fields(child, process3)

        self.assertEqual(image2.uuid, file1.id.split("--")[1])
        self._check_process_image_reference_fields(image2, file1)

        self._check_process_object_references(process, parent, child, image1, image2)

        self._check_process_single_fields(satan, process4)

    def test_stix21_bundle_with_registry_key_objects_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_registry_key_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, key1, key2, key3, user, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 6)
        multiple1, multiple2, value1, value2, creator_user, single = misp_objects

        self._check_registry_key_object(multiple1, od1, key1)
        self._check_registry_key_object(
            multiple2, od1, key2, value1, value2, indicator=indicator
        )
        self._check_registry_key_object(single, od2, key3)

        self.assertEqual(creator_user.uuid, user.id.split('--')[1])
        self.assertEqual(creator_user.name, 'user-account')
        self.assertEqual(
            creator_user.comment,
            f'Observed Data ID: {od1.id} - Observed Data ID: {od2.id}'
        )
        self.assertEqual(creator_user.timestamp, od1.modified)
        self._assert_multiple_equal(
            creator_user.first_seen, od1.first_observed, od2.first_observed
        )
        self._check_creator_user_fields(creator_user, user, user.id)

        self._check_registry_key_references(
            creator_user, multiple2, single, value1.uuid, value2.uuid
        )

    def test_stix21_bundle_with_registry_key_observables_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_registry_key_observables_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, key1, key2, key3, user, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 6)
        regkey1, regkey2, value1, value2, creator_user, regkey3 = misp_objects
        self._assert_multiple_equal(
            regkey1.name, regkey2.name, regkey3.name, "registry-key"
        )
        self._assert_multiple_equal(value1.name, value2.name, "registry-key-value")

        self.assertEqual(regkey1.uuid, key1.id.split("--")[1])
        modified = self._check_registry_key_with_values_fields(regkey1, key1)
        self.assertEqual(modified.value, key1.modified_time)

        self.assertEqual(regkey2.uuid, key2.id.split("--")[1])
        modified = self._check_registry_key_fields(regkey2, key2, indicator=indicator)
        self.assertEqual(modified.value, key2.modified_time)

        value1_id = f"{key2.id} - values - 0"
        self.assertEqual(value1.uuid, uuid5(UUIDv4, value1_id))
        self._check_registry_key_value_fields(value1, key2["values"][0], value1_id)

        value2_id = f"{key2.id} - values - 1"
        self.assertEqual(value2.uuid, uuid5(UUIDv4, value2_id))
        self._check_registry_key_value_fields(value2, key2["values"][1], value2_id)

        self.assertEqual(creator_user.uuid, user.id.split("--")[1])
        self.assertEqual(creator_user.name, "user-account")
        self._check_creator_user_fields(creator_user, user, user.id)

        self.assertEqual(regkey3.uuid, key3.id.split("--")[1])
        modified = self._check_registry_key_with_values_fields(regkey3, key3)
        self.assertEqual(modified.value, key3.modified_time)

        self._check_registry_key_references(
            creator_user, regkey2, regkey3, value1.uuid, value2.uuid
        )

    def test_stix21_bundle_with_software_objects_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_software_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, software1, software2, software3, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects

        self._check_software_object(multiple1, od1, software1)
        self._check_software_object(multiple2, od1, software2, indicator=indicator)

        self.assertEqual(single.name, 'software')
        self._check_misp_object_fields(single, od2, software3.id)
        self._check_software_with_swid_fields(single, software3)

    def test_stix21_bundle_with_software_observables_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_software_observables_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, software1, software2, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 2)
        software_object1, software_object2 = misp_objects
        self._assert_multiple_equal(
            software_object1.name, software_object2.name, "software"
        )

        self.assertEqual(software_object1.uuid, software1.id.split("--")[1])
        self._check_software_fields(software_object1, software1, indicator=indicator)

        self.assertEqual(software_object2.uuid, software2.id.split("--")[1])
        self._check_software_with_swid_fields(software_object2, software2)

    def test_stix21_bundle_with_url_attributes_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_url_attributes_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, url_1, url_2, url_3, indicator = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        m_url1, m_url2, s_url = attributes
        self._check_generic_attribute(od1, url_1, m_url1, 'url')
        self._check_generic_attribute(od1, url_2, m_url2, 'url')
        self._check_indicator_ids_attribute(
            s_url, od2, f'{indicator.id} - {url_3.id}'
        )
        self.assertEqual(s_url.type, 'url')
        self.assertEqual(s_url.value, url_3.value)

    def test_stix21_bundle_with_url_observable_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_url_observable_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, url, indicator = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 1)
        url_attribute = attributes[0]
        self.assertEqual(url_attribute.type, 'url')
        self.assertEqual(
            url_attribute.uuid, uuid5(UUIDv4, f'{indicator.id} - {url.id}')
        )
        self.assertEqual(url_attribute.value, url.value)

    def test_stix21_bundle_with_user_account_objects_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_user_account_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, user1, user2, user3, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects
        self._assert_multiple_equal(
            multiple1.name, multiple2.name, single.name, 'user-account'
        )

        self._check_misp_object_fields(multiple1, od1, user1.id)
        self.assertEqual(len(multiple1.attributes), 11)
        self._check_user_account_fields(
            multiple1.attributes[:7], user1, indicator=indicator
        )
        self._check_user_account_timeline_fields(
            multiple1.attributes[7:-1], user1
        )
        password_last_changed = multiple1.attributes[-1]
        self.assertEqual(
            password_last_changed.object_relation, 'password_last_changed'
        )
        self.assertEqual(
            password_last_changed.value, user1.credential_last_changed
        )
        self.assertEqual(
            password_last_changed.uuid,
            uuid5(
                UUIDv4,
                f'{user1.id} - password_last_changed'
                f' - {password_last_changed.value}'
            )
        )

        self._check_misp_object_fields(multiple2, od1, user2.id)
        self._check_user_account_twitter_fields(
            multiple2, user2, indicator=indicator
        )

        self._check_misp_object_fields(single, od2, user3.id)
        self.assertEqual(len(single.attributes), 11)
        self._check_user_account_fields(single.attributes[:7], user3)
        self._check_user_account_extension_fields(
            single.attributes[7:], user3.extensions['unix-account-ext'],
            user3.id
        )

    def test_stix21_bundle_with_user_account_observables_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_user_account_observables_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, user1, user2, user3, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        user_account1, user_account2, user_account3 = misp_objects
        self._assert_multiple_equal(
            user_account1.name, user_account2.name, user_account3.name, "user-account"
        )

        self.assertEqual(user_account1.uuid, user1.id.split("--")[1])
        self._check_user_account_object(user_account1, user1)

        self.assertEqual(user_account2.uuid, user2.id.split("--")[1])
        self._check_user_account_twitter_fields(
            user_account2, user2, indicator=indicator
        )

        self.assertEqual(user_account3.uuid, user3.id.split("--")[1])
        self.assertEqual(len(user_account3.attributes), 11)
        self._check_user_account_fields(user_account3.attributes[:7], user3)
        self._check_user_account_extension_fields(
            user_account3.attributes[7:], user3.extensions["unix-account-ext"], user3.id
        )

    def test_stix21_bundle_with_wrapped_objects_and_indicators(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_wrapped_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *stix_objects, observed_data = bundle.objects
        indicators = [obj for obj in stix_objects if obj.type == 'indicator']
        scos = [obj for obj in stix_objects if obj.type != 'indicator']
        misp_content = self._check_misp_event_features_from_grouping(event, grouping)
        for misp_object in misp_content:
            self.assertEqual(misp_object.timestamp, observed_data.modified)
            self.assertEqual(misp_object.first_seen, observed_data.first_observed)
            self.assertEqual(misp_object.last_seen, observed_data.last_observed)
        self._check_wrapped_observable_objects_and_indicators(misp_content, scos, indicators)

    def test_stix21_bundle_with_wrapped_observables_and_indicators(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_wrapped_observables_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *stix_objects = bundle.objects
        indicators = [obj for obj in stix_objects if obj.type == 'indicator']
        scos = [obj for obj in stix_objects if obj.type != 'indicator']
        misp_content = self._check_misp_event_features_from_grouping(event, grouping)
        self._check_wrapped_observable_objects_and_indicators(misp_content, scos, indicators)

    def test_stix21_bundle_with_x509_objects_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_x509_objects_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, od1, od2, cert1, cert2, cert3, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 3)
        multiple1, multiple2, single = misp_objects
        self._check_x509_object(multiple1, od1, cert3, indicator=indicator)
        self._check_x509_object(multiple2, od1, cert1)
        self._check_x509_object(single, od2, cert2)

    def test_stix21_bundle_with_x509_observables_and_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_x509_observable_and_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, certificate, indicator = bundle.objects
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), 1)
        x509_object = misp_objects[0]
        self.assertEqual(x509_object.name, "x509")
        self.assertEqual(x509_object.uuid, certificate.id.split("--")[1])
        self._check_x509_fields(x509_object, certificate, indicator=indicator)

    ############################################################################
    #                      STANDALONE INDICATOR TESTS                         #
    ############################################################################

    def test_stix21_bundle_with_artifact_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_artifact_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 1)
        artifact_object = misp_content[0]
        self.assertEqual(artifact_object.name, 'artifact')
        self.assertEqual(artifact_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(artifact_object.timestamp, indicator.modified)
        self.assertEqual(len(artifact_object.attributes), 6)
        mime_type, payload_bin, md5, sha1, sha256, decryption_key = artifact_object.attributes
        self._check_artifact_indicator(
            indicator, mime_type, payload_bin, md5, sha1, sha256
        )
        self.assertTrue(decryption_key.to_ids)
        self.assertEqual(decryption_key.type, 'text')
        self.assertEqual(decryption_key.object_relation, 'decryption_key')
        self.assertEqual(decryption_key.value, 'infected')
        self.assertEqual(
            decryption_key.uuid,
            uuid5(UUIDv4, f'{indicator.id} - decryption_key - infected')
        )
        self._populate_ext_indicator_documentation(
            misp_object=artifact_object, indicator=indicator
        )

    def test_stix21_bundle_with_as_indicators(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_as_indicators()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator1, indicator2 = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 2)
        asn_object, as_attribute = misp_content
        self._check_asn_indicator_object(indicator1, asn_object)
        self._check_as_indicator_attribute(indicator2, as_attribute)
        self._populate_ext_indicator_documentation(
            misp_object=asn_object, indicator=indicator1
        )
        self._populate_ext_indicator_documentation(
            name='AS', attribute=as_attribute, indicator=indicator2
        )

    def test_stix21_bundle_with_domain_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 1)
        self._check_domain_indicator_attribute(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            attribute=misp_content[0], indicator=indicator
        )

    def test_stix21_bundle_with_domain_ip_indicators(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_domain_ip_indicators()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator1, indicator2 = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 2)
        domain_ip_object1, domain_ip_object2 = misp_content
        self._check_domain_ip_indicator_object(indicator1, domain_ip_object1)
        self._check_domain_ip_indicator_object(indicator2, domain_ip_object2)
        self._populate_ext_indicator_documentation(
            misp_object=domain_ip_object1, indicator=indicator1
        )

    def test_stix21_bundle_with_directory_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_directory_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 1)
        self._check_directory_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            misp_object=misp_content[0], indicator=indicator
        )

    def test_stix21_bundle_with_email_address_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_email_address_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 1)
        self._check_email_address_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            attribute=misp_content[0], indicator=indicator
        )

    def test_stix21_bundle_with_email_message_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_email_message_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 1)
        self._check_email_message_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            misp_object=misp_content[0], indicator=indicator
        )

    def test_stix21_bundle_with_file_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_file_indicators()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, file_indicator, file_pe_indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 4)
        file_object, *file_pe_objects = misp_content
        self._check_file_indicator(file_indicator, file_object)
        self._check_file_pe_indicator(file_pe_indicator, *file_pe_objects)
        self._populate_ext_indicator_documentation(
            misp_object=file_object, indicator=file_indicator
        )

    def test_stix21_bundle_with_ip_address_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_ip_address_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 1)
        self._check_ip_address_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            attribute=misp_content[0], indicator=indicator
        )

    def test_stix21_bundle_with_mac_address_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_mac_address_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 1)
        self._check_mac_address_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            attribute=misp_content[0], indicator=indicator
        )

    def test_stix21_bundle_with_mutex_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_mutex_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 1)
        self._check_mutex_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            attribute=misp_content[0], indicator=indicator
        )

    def test_stix21_bundle_with_network_traffic_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_network_traffic_indicators()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, traffic_indicator, socket_indicator, mac_indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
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

    def test_stix21_bundle_with_process_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_process_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 1)
        self._check_process_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            misp_object=misp_content[0], indicator=indicator
        )

    def test_stix21_bundle_with_registry_key_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_registry_key_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, regkey_indicator, regkey_value_indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 4)
        regkey_object, *regkey_value_objects = misp_content
        self._check_registry_key_indicator(regkey_indicator, regkey_object)
        self._check_registry_key_value_indicator(
            regkey_value_indicator, *regkey_value_objects
        )
        self._populate_ext_indicator_documentation(
            misp_object=regkey_object, indicator=regkey_indicator
        )

    def test_stix21_bundle_with_software_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_software_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 1)
        self._check_software_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            misp_object=misp_content[0], indicator=indicator
        )

    def test_stix21_bundle_with_url_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_url_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 1)
        self._check_url_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            attribute=misp_content[0], indicator=indicator
        )

    def test_stix21_bundle_with_user_account_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_user_account_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 1)
        self._check_user_account_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            misp_object=misp_content[0], indicator=indicator
        )

    def test_stix21_bundle_with_x509_indicator(self):
        bundle = TestExternalSTIX21Bundles.get_bundle_with_x509_indicator()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_content = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(len(misp_content), 1)
        self._check_x509_indicator(indicator, misp_content[0])
        self._populate_ext_indicator_documentation(
            misp_object=misp_content[0], indicator=indicator
        )
