#!/usr/bin/env python
# -*- coding: utf-8 -*-

import json
from datetime import datetime, timezone
from uuid import uuid5
from misp_stix_converter.tools.misp_object_templates import (
    _ORIGINAL_NAMES_PROPERTY, _custom_property_name_from_extension)
from .test_internal_stix21_bundles import (
    _TESTFILES_PATH, TestInternalSTIX21Bundles, TLP_1_0_EXPECTED_TAGS,
    TLP_2_0_EXPECTED_TAGS)
from ._test_stix import MISP_PROPERTY_EXTENSION_ID, TestSTIX21
from ._test_stix_import import (
    SANITISED_TAG_PREDICATE, SANITISED_TAG_VALUE, SMUGGLING_TAG_PREDICATE,
    SMUGGLING_TAG_VALUE, UNUSABLE_TAG_SLOT, TestInternalSTIX2Import,
    TestSTIX21Import, UUIDv4, _shipped_object_templates)


class TestInternalSTIX21Import(TestInternalSTIX2Import, TestSTIX21, TestSTIX21Import):

    ############################################################################
    #                   STIX 2.1 SPECIFIC CHECKING FUNCTIONS                   #
    ############################################################################

    def _check_observed_data_attribute(self, attribute, observed_data):
        self.assertEqual(attribute.uuid, observed_data.id.split('--')[1])
        self._assert_multiple_equal(
            attribute.timestamp, observed_data.created, observed_data.modified
        )
        self._check_attribute_labels(attribute, observed_data.labels)
        return observed_data.object_refs

    def _check_observed_data_object(self, misp_object, observed_data):
        self.assertEqual(misp_object.uuid, observed_data.id.split('--')[1])
        self._assert_multiple_equal(
            misp_object.timestamp, observed_data.created, observed_data.modified
        )
        self._check_object_labels(misp_object, observed_data.labels)
        return observed_data.object_refs

    def _check_patterning_language_attribute(self, attribute, indicator):
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, indicator.pattern_type)
        self._assert_multiple_equal(
            attribute.timestamp,
            indicator.created,
            indicator.modified
        )
        self.assertEqual(attribute.comment, indicator.description)
        self._check_attribute_labels(attribute, indicator.labels)
        self.assertEqual(attribute.value, indicator.pattern)

    ############################################################################
    #                      CLASSIFICATION OVERRIDE TESTS                       #
    ############################################################################

    def test_stix21_classification_auto_detection_warns_and_explicit_is_silent(self):
        from misp_stix_converter import stix_2_to_misp
        from pathlib import Path
        from tempfile import TemporaryDirectory
        bundle = TestInternalSTIX21Bundles.get_bundle_with_domain_indicator_attribute()
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'internal.stix21.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                f.write(bundle.serialize())
            results = stix_2_to_misp(filename, output_dir=Path(tmp_dir))
            self.assertEqual(results['success'], 1)
            self.assertTrue(
                any(
                    'selected from the document content' in warning
                    for warnings in results['warnings'].values()
                    for warning in warnings
                )
            )
            results = stix_2_to_misp(
                filename, classification='internal', output_dir=Path(tmp_dir),
                overwrite=True
            )
            self.assertEqual(results['success'], 1)
            self.assertNotIn('warnings', results)

    def test_stix21_classification_forced_external_warns_on_mismatch(self):
        from misp_stix_converter import stix_2_to_misp
        from pathlib import Path
        from tempfile import TemporaryDirectory
        bundle = TestInternalSTIX21Bundles.get_bundle_with_domain_indicator_attribute()
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'internal.stix21.json'
            with open(filename, 'wt', encoding='utf-8') as f:
                f.write(bundle.serialize())
            results = stix_2_to_misp(
                filename, classification='external', output_dir=Path(tmp_dir)
            )
            self.assertEqual(results['success'], 1)
            self.assertTrue(
                any(
                    'detected as internal' in warning
                    for warnings in results['warnings'].values()
                    for warning in warnings
                )
            )

    def test_stix21_record_classification_on_internal_content(self):
        self._check_record_classification_on_internal_content(
            TestInternalSTIX21Bundles.get_bundle_with_domain_indicator_attribute()
        )

    def test_stix21_detection_logs_a_warning(self):
        from misp_stix_converter.tools.stix2_to_misp_helpers import (
            is_stix2_from_misp)
        bundle = TestInternalSTIX21Bundles.get_bundle_with_domain_indicator_attribute()
        with self.assertLogs('misp_stix_converter', level='WARNING'):
            self.assertTrue(is_stix2_from_misp(bundle.objects))

    def test_stix21_output_writes_are_owner_only_and_refuse_to_overwrite(self):
        from misp_stix_converter import stix_2_to_misp
        from pathlib import Path
        from tempfile import TemporaryDirectory
        bundles = TestInternalSTIX21Bundles
        with TemporaryDirectory() as tmp_dir:
            single = Path(tmp_dir) / 'single.stix21.json'
            with open(single, 'wt', encoding='utf-8') as f:
                f.write(
                    bundles.get_bundle_with_domain_indicator_attribute(
                        ).serialize()
                )
            self._check_output_write_safety(
                stix_2_to_misp, single, single_event=True
            )
            # A bundle carrying more than one Report takes the multi-event
            # branch, which builds its per-event file outside the output
            # funnels
            multiple = Path(tmp_dir) / 'multiple.stix21.json'
            with open(multiple, 'wt', encoding='utf-8') as f:
                f.write(bundles.get_bundle_with_multiple_reports().serialize())
            self._check_output_write_safety(stix_2_to_misp, multiple)

    def _multiple_reports_file(self, directory):
        # 2 Reports, so `single_event` alone selects which branch builds the
        # output path
        from pathlib import Path
        filename = Path(directory) / 'multiple.stix21.json'
        with open(filename, 'wt', encoding='utf-8') as f:
            f.write(
                TestInternalSTIX21Bundles.
                get_bundle_with_multiple_reports().serialize()
            )
        return filename

    def test_stix21_output_dir_takes_a_str_and_is_created(self):
        from misp_stix_converter import stix_2_to_misp
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp_dir:
            self._check_output_dir_handling(
                stix_2_to_misp, self._multiple_reports_file(tmp_dir),
                outputs=2
            )

    def test_stix21_output_dir_refuses_an_existing_file(self):
        from misp_stix_converter import stix_2_to_misp
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp_dir:
            self._check_output_dir_refuses_a_file(
                stix_2_to_misp, self._multiple_reports_file(tmp_dir),
                Path(tmp_dir) / 'not-a-directory'
            )

    def test_stix21_classification_rejects_invalid_value(self):
        from misp_stix_converter import stix_2_to_misp
        with self.assertRaises(ValueError):
            stix_2_to_misp('unused.json', classification='banana')

    def test_stix21_object_template_name_validation(self):
        from misp_stix_converter.tools.misp_object_templates import (
            _is_template_name)
        from pymisp import AbstractMISP
        for name in ('../../../../etc', 'foo/bar', 'foo\\bar', '..', '.',
                     'bank account', 'bank\taccount', '', '-dash-first',
                     None, 42):
            self.assertFalse(
                _is_template_name(name),
                f'{name!r} must not reach template resolution'
            )
        # Every template pymisp ships keeps resolving as before, upper case
        # and underscores included.
        templates = [
            path.name for path in AbstractMISP().misp_objects_path.iterdir()
            if path.is_dir()
        ]
        self.assertTrue(templates)
        for template in templates:
            self.assertTrue(
                _is_template_name(template),
                f'{template} is a template name pymisp ships'
            )

    ############################################################################
    #                       MISP ATTRIBUTES IMPORT TESTS                       #
    ############################################################################

    def test_stix21_duplicate_invalid_marking_definitions_are_reported(self):
        # The invalid objects path is the loader's, not a parser's: an
        # Internal bundle failing `stix2` parsing recovers and applies the
        # last of the Marking Definitions sharing an id just like an External
        # one, and pays the same warning for it.
        from misp_stix_converter.tools import load_stix2_content
        marking_id = 'marking-definition--11111111-1111-4111-8111-111111111111'
        bundle = load_stix2_content(
            {
                'type': 'bundle',
                'id': 'bundle--314e4210-e41a-4952-9f3c-135d7d577112',
                'objects': [
                    {
                        'type': 'identity', 'spec_version': '2.1',
                        'id': 'identity--a0c22599-9e58-4da4-96ac-7051603fa951',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'MISP-Project',
                        'identity_class': 'organization'
                    },
                    {
                        'type': 'grouping', 'spec_version': '2.1',
                        'id': 'grouping--a6ef17d6-91cb-4a05-b10b-2f045daf874c',
                        'created_by_ref': 'identity--a0c22599-9e58-4da4-96ac-7051603fa951',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'MISP-STIX-Converter test event',
                        'context': 'suspicious-activity',
                        'labels': [
                            'Threat-Report', 'misp:tool="MISP-STIX-Converter"'
                        ],
                        'object_refs': [
                            'indicator--91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f'
                        ]
                    },
                    {
                        'type': 'indicator', 'spec_version': '2.1',
                        'id': 'indicator--91ae0a21-c7ae-4c7f-b84b-b84a7ce53d1f',
                        'created_by_ref': 'identity--a0c22599-9e58-4da4-96ac-7051603fa951',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'pattern': "[domain-name:value = 'circl.lu']",
                        'pattern_type': 'stix',
                        'pattern_version': '2.1',
                        'valid_from': '2020-10-25T16:22:00Z',
                        'kill_chain_phases': [
                            {
                                'kill_chain_name': 'misp-category',
                                'phase_name': 'Network activity'
                            }
                        ],
                        'labels': [
                            'misp:type="domain"',
                            'misp:category="Network activity"'
                        ],
                        'object_marking_refs': [marking_id]
                    },
                    *self._invalid_tlp_markings(
                        marking_id, 'white', 'red'
                    )
                ]
            }
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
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

    def test_stix21_dangling_object_refs_are_reported(self):
        # An Internal Grouping lists the observable objects its Observed Data
        # consumed, which is why observable references are skipped before any
        # lookup: the skip took the references to objects the bundle never
        # carried with it.
        dangling_refs = (
            'domain-name--11111111-1111-4111-8111-111111111111',
            'indicator--22222222-2222-4222-8222-222222222222',
            'marking-definition--33333333-3333-4333-8333-333333333333'
        )
        bundle = self._load_stix21_content_with_object_refs(
            *dangling_refs, internal=True
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        for object_ref in dangling_refs:
            self._check_dangling_object_ref_error(
                object_ref, self.parser.errors
            )
        # what the bundle does carry is converted all the same
        self.assertEqual(len(self.parser.misp_event.attributes), 2)

    def test_stix21_resolved_object_refs_are_not_reported(self):
        # The observable objects a MISP export lists next to their Observed
        # Data are converted with it: references that resolve, reported by
        # nothing.
        bundle = self._load_stix21_content_with_object_refs(internal=True)
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self._check_dangling_object_ref_error_absence(self.parser.errors)
        self.assertEqual(len(self.parser.misp_event.attributes), 2)

    def test_stix21_dangling_observable_ref_without_observable_objects(self):
        # The observable objects are only mapped once one is loaded: a bundle
        # carrying none is the shape the reference has nothing to be looked
        # up in.
        object_ref = 'domain-name--11111111-1111-4111-8111-111111111111'
        bundle = self._load_stix21_content_with_object_refs(
            object_ref, internal=True, observables=False
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self._check_dangling_object_ref_error(object_ref, self.parser.errors)
        self.assertEqual(len(self.parser.misp_event.attributes), 1)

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
            internal=True,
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
        # The invalid objects path is the loader's, shared with the External
        # parser - the sweep reporting what it diverted is shared too.
        indicator_id = 'indicator--44444444-4444-4444-8444-444444444444'
        marking_id = 'marking-definition--55555555-5555-4555-8555-555555555555'
        bundle = self._load_stix21_content_with_object_refs(
            internal=True,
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
            internal=True,
            carried=(self._invalid_indicator(indicator_id),)
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self._check_dangling_object_ref_error(indicator_id, self.parser.errors)
        self._check_unreferenced_invalid_object_error_absence(
            self.parser.errors
        )

    def test_stix21_dash_meta_fields_are_frozen(self):
        self._check_dash_meta_fields_are_frozen()

    @classmethod
    def _rewrite_original_names(cls, bundle, edit_channel):
        # The channel a round trip edits is the custom property one: the
        # bundles from before the channel, or with a stale one, are Custom
        # Syntax bundles, which the export wrote until the MISP property
        # extension and the import still reads. So the edit runs on the
        # export rendered as the Custom Syntax wrote it. A custom galaxy
        # cluster keeps the channel of its `misp-galaxy-cluster` type, which
        # spells its `meta` keys as the custom property did.
        bundle = super()._rewrite_original_names(
            cls._in_custom_syntax(bundle), edit_channel
        )
        return super()._rewrite_original_names(
            bundle, edit_channel, channel_name='original_names'
        )

    @staticmethod
    def _in_custom_syntax(bundle):
        # Each value of the MISP property extension as a custom property,
        # and its channel spelling the custom property names
        def rewritten(stix_object):
            extensions = dict(stix_object.get('extensions', {}))
            body = extensions.pop(MISP_PROPERTY_EXTENSION_ID, None)
            if body is None:
                return stix_object
            fields = {
                field: value for field, value in stix_object.items()
                if field != 'extensions'
            }
            if extensions:
                fields['extensions'] = extensions
            for name, value in body.items():
                if name == 'original_names':
                    fields[_ORIGINAL_NAMES_PROPERTY] = {
                        _custom_property_name_from_extension(key): original
                        for key, original in value.items()
                    }
                elif name != 'extension_type':
                    fields[_custom_property_name_from_extension(name)] = value
            return type(stix_object)(**fields, allow_custom=True)

        return type(bundle)(
            *(rewritten(stix_object) for stix_object in bundle.objects),
            allow_custom=True
        )

    def test_stix21_galaxy_meta_keys_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_galaxy_meta_keys_round_trip(MISPtoSTIX21Parser())

    def test_stix21_custom_galaxy_meta_keys_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_custom_galaxy_meta_keys_round_trip(MISPtoSTIX21Parser())

    def test_stix21_pre_channel_galaxy_meta_keys(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_pre_channel_galaxy_meta_keys(MISPtoSTIX21Parser())

    def test_stix21_unknown_original_names_entry(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_unknown_original_names_entry(MISPtoSTIX21Parser())

    def test_stix21_unknown_original_names_entry_on_a_custom_galaxy(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_unknown_original_names_entry_on_a_custom_galaxy(
            MISPtoSTIX21Parser(), channel_name='original_names'
        )

    def test_stix21_colliding_galaxy_meta_keys_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_colliding_galaxy_meta_keys_round_trip(MISPtoSTIX21Parser())

    def test_stix21_country_galaxy_meta_keys_round_trip(self):
        # `country` maps to an SDO in 2.1 only (`location`), so its meta keys
        # travel in the MISP property extension here (as custom properties in
        # the bundles exported before it) and inside the `x_misp_meta`
        # dictionary in 2.0. That divergence is why we recorded `Capital` as
        # never lowercased while counting it as lost, and why the dashed
        # `budapest-convention` was pruned from `dash_meta_fields` as dead
        # while 2.1 still needed it. The channel settles both.
        from copy import deepcopy
        from misp_stix_converter import MISPtoSTIX21Parser
        from .test_events import _BASE_EVENT, _TEST_COUNTRY_GALAXY
        event = deepcopy(_BASE_EVENT)
        galaxy = deepcopy(_TEST_COUNTRY_GALAXY)
        galaxy['GalaxyCluster'][0]['meta']['budapest-convention'] = ['Ratified']
        event['Event']['Galaxy'] = [galaxy]
        expected = galaxy['GalaxyCluster'][0]['meta']
        meta = self._round_trip_galaxy_cluster_meta(
            MISPtoSTIX21Parser(), event
        )
        self.assertEqual(
            {key: self._meta_elements(value) for key, value in meta.items()},
            {key: self._meta_elements(value) for key, value in expected.items()}
        )
        self.assertEqual(dict(self.parser.warnings), {})
        self.assertEqual(dict(self.parser.errors), {})
        # A 2.1 country bundle from before the channel - 2026.9.16 shipped
        # them - still needs the list to give `budapest-convention` its `-`
        # back, which is why that entry is restored rather than left pruned.
        legacy = self._round_trip_galaxy_cluster_meta(
            MISPtoSTIX21Parser(), event, edit_channel=lambda channel: None,
            keep_dash_meta_fields=True
        )
        self.assertEqual(
            self._meta_elements(legacy['budapest-convention']), ['Ratified']
        )
        self.assertEqual(legacy['capital'], 'Stockholm')

    def test_stix21_escaped_galaxy_meta_keys_round_trip(self):
        # A key the escape changed comes back as MISP spelled it, the one
        # folding to the channel's own name included, which the custom
        # property syntax dropped. Channel only: the list is emptied.
        from misp_stix_converter import MISPtoSTIX21Parser
        from .test_events import (
            get_event_with_galaxy_meta_key_folding_to_the_channel,
            get_event_with_galaxy_meta_key_the_extension_escapes)
        for getter in (get_event_with_galaxy_meta_key_folding_to_the_channel,
                       get_event_with_galaxy_meta_key_the_extension_escapes):
            with self.subTest(event=getter.__name__):
                event = getter()
                expected = event['Event']['Galaxy'][0]['GalaxyCluster'][0]['meta']
                meta = self._round_trip_galaxy_cluster_meta(
                    MISPtoSTIX21Parser(), event
                )
                self.assertEqual(sorted(meta), sorted(expected))
                for key, value in expected.items():
                    if key != 'synonyms':
                        self.assertEqual(
                            self._meta_elements(meta[key]), value
                        )
                self.assertEqual(dict(self.parser.warnings), {})
                self.assertEqual(dict(self.parser.errors), {})

    def test_stix21_first_and_last_seen_galaxy_meta_round_trip(self):
        # On the four types with no such property, which the custom property
        # syntax lost
        from misp_stix_converter import MISPtoSTIX21Parser
        from .test_events import (
            get_event_with_galaxies_with_first_and_last_seen)
        event = get_event_with_galaxies_with_first_and_last_seen()
        export_parser = MISPtoSTIX21Parser()
        export_parser.parse_misp_event(event['Event'])
        self.parser.load_stix_bundle(export_parser.bundle)
        self.parser.parse_stix_bundle()
        clusters = {
            cluster.uuid: cluster
            for galaxy in self.parser.misp_event.galaxies
            for cluster in galaxy.clusters
        }
        *galaxies, _ = event['Event']['Galaxy']
        self.assertEqual(len(galaxies), 4)
        for galaxy in galaxies:
            cluster = galaxy['GalaxyCluster'][0]
            meta = clusters[cluster['uuid']].meta
            for field in ('first_seen', 'last_seen'):
                self.assertEqual(
                    self._meta_elements(meta[field]), cluster['meta'][field]
                )
        self.assertEqual(dict(self.parser.warnings), {})
        self.assertEqual(dict(self.parser.errors), {})

    @staticmethod
    def _with_edited_last_object(bundle, edit):
        # The bundle, with its last object edited as a dictionary, for the
        # content no fixture holds as it is
        from stix2.parsing import dict_to_stix2
        content = json.loads(bundle.serialize())
        edit(content['objects'][-1])
        return dict_to_stix2(content, allow_custom=True)

    def test_stix21_escaped_galaxy_meta_keys_in_the_extension(self):
        # The channel spells back the names the fold or the escape changed,
        # the reserved one included, and a name it does not list is read as
        # written: no escape is stripped from a meta key
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_threat_actor_galaxy_with_escaped_meta_keys()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        cluster = self.parser.misp_event.galaxies[0].clusters[0]
        self.assertEqual(
            cluster.meta,
            {
                'origin:Temp.Hex': 'Microsoft',
                'Original Names': 'Vixen Panda',
                'misp_xy': 'unchanged by the fold'
            }
        )
        self.assertEqual(dict(self.parser.warnings), {})
        self.assertEqual(dict(self.parser.errors), {})

    def test_stix21_first_and_last_seen_galaxy_meta_in_the_extension(self):
        # The four types with no `first_seen` / `last_seen` of their own carry
        # them in the extension, read back as meta like any other key. The
        # custom property syntax writes the same keys unprefixed, and those
        # are still dropped
        from misp_stix_converter import InternalSTIX2toMISPParser
        from stix2.parsing import dict_to_stix2
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_galaxies_with_first_and_last_seen()
        content = json.loads(bundle.serialize())
        for stix_object in content['objects']:
            extension = stix_object.get('extensions', {}).pop(
                MISP_PROPERTY_EXTENSION_ID, None
            )
            if extension is not None:
                del stix_object['extensions']
                for field in ('first_seen', 'last_seen'):
                    stix_object[field] = extension[field]
        expected = {
            stix_object.id: {
                field: self._custom_value(stix_object, f'x_misp_{field}')
                for field in ('first_seen', 'last_seen')
            }
            for stix_object in self._bundle_objects(bundle)[2:]
        }
        self.assertEqual(len(expected), 4)
        for syntax, stix_bundle, seen in (
                ('extension', bundle, True),
                ('custom', dict_to_stix2(content, allow_custom=True), False)):
            with self.subTest(syntax=syntax):
                parser = InternalSTIX2toMISPParser()
                parser.load_stix_bundle(stix_bundle)
                parser.parse_stix_bundle()
                clusters = {
                    cluster.uuid: cluster
                    for galaxy in parser.misp_event.galaxies
                    for cluster in galaxy.clusters
                }
                self.assertEqual(len(clusters), 4)
                for object_id, timestamps in expected.items():
                    meta = clusters[object_id.split('--')[1]].meta
                    for field, value in timestamps.items():
                        if seen:
                            self.assertEqual(meta[field], value)
                        else:
                            self.assertNotIn(field, meta)
                self.assertEqual(dict(parser.errors), {})

    def test_stix21_galaxy_meta_keys_named_as_fixed_misp_fields(self):
        # A meta key is free-form: one named as a fixed MISP field of another
        # object type is a meta key like any other, with no type of its own
        bundle = self._with_edited_last_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_threat_actor_galaxy(),
            lambda threat_actor: threat_actor['extensions'][
                MISP_PROPERTY_EXTENSION_ID
            ].update({'opinion': 'Moderate', 'author_ref': ['Someone']})
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        meta = self.parser.misp_event.galaxies[0].clusters[0].meta
        self.assertEqual(meta['opinion'], 'Moderate')
        self.assertEqual(meta['author_ref'], ['Someone'])
        self.assertEqual(dict(self.parser.errors), {})

    def test_stix21_galaxy_meta_keys_in_both_syntaxes(self):
        # Each channel spells the names of its own syntax
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_threat_actor_galaxy_with_both_channels()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        cluster = self.parser.misp_event.galaxies[0].clusters[0]
        self.assertEqual(
            cluster.meta,
            {'origin:Storm-0558': 'Microsoft', 'origin:Temp.Hex': 'Microsoft'}
        )
        self.assertEqual(dict(self.parser.warnings), {})
        self.assertEqual(dict(self.parser.errors), {})

    def test_stix21_galaxy_meta_channels_spell_their_own_syntax_only(self):
        # The extension's channel neither spells a custom property nor stands
        # for the channel the custom property syntax lacks: with none of its
        # own, the custom property is still restored by `dash_meta_fields`
        def edit(threat_actor):
            del threat_actor['x_misp_origin_storm_0558']
            del threat_actor['x_misp_original_names']
            threat_actor['x_misp_cfr_type_of_incident'] = 'Denial of service'
            threat_actor['extensions'][MISP_PROPERTY_EXTENSION_ID][
                'original_names']['cfr_type_of_incident'] = 'CFR Type'

        bundle = self._with_edited_last_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_threat_actor_galaxy_with_both_channels(),
            edit
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        cluster = self.parser.misp_event.galaxies[0].clusters[0]
        self.assertEqual(
            cluster.meta,
            {
                'cfr-type-of-incident': 'Denial of service',
                'origin:Temp.Hex': 'Microsoft'
            }
        )
        warning, = self._reported_messages(self.parser.warnings)
        for text in (
                f"extensions.'{MISP_PROPERTY_EXTENSION_ID}'.original_names",
                '"cfr_type_of_incident"'):
            self.assertIn(text, warning)
        self.assertEqual(dict(self.parser.errors), {})

    def test_stix21_unknown_original_names_entry_in_the_extension(self):
        # An entry naming nothing is ignored, and reported as the bundle
        # spells it: the keys the object does carry are unaffected
        bundle = self._with_edited_last_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_threat_actor_galaxy_with_escaped_meta_keys(),
            lambda threat_actor: threat_actor['extensions'][
                MISP_PROPERTY_EXTENSION_ID
            ]['original_names'].update({'never_written': 'Never Written'})
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        meta = self.parser.misp_event.galaxies[0].clusters[0].meta
        self.assertNotIn('Never Written', meta)
        self.assertEqual(meta['origin:Temp.Hex'], 'Microsoft')
        warning, = self._reported_messages(self.parser.warnings)
        for text in (
                f"extensions.'{MISP_PROPERTY_EXTENSION_ID}'.original_names",
                '"never_written"', bundle.objects[-1].id):
            self.assertIn(text, warning)
        self.assertNotIn('x_misp_', warning)
        self.assertEqual(dict(self.parser.errors), {})

    def test_stix21_dash_meta_fields_serve_the_custom_syntax_only(self):
        # The list restores the `-` of a custom property exported before the
        # channel existed. The extension came with the channel, so a name it
        # carries with no channel is read as written
        from misp_stix_converter import InternalSTIX2toMISPParser
        without_channel = self._with_edited_last_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_threat_actor_galaxy(),
            lambda threat_actor: threat_actor['extensions'][
                MISP_PROPERTY_EXTENSION_ID
            ].pop('original_names')
        )
        for syntax, bundle, key in (
                ('custom',
                 TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy(),
                 'cfr-type-of-incident'),
                ('extension', without_channel, 'cfr_type_of_incident')):
            with self.subTest(syntax=syntax):
                parser = InternalSTIX2toMISPParser()
                parser.load_stix_bundle(bundle)
                parser.parse_stix_bundle()
                meta = parser.misp_event.galaxies[0].clusters[0].meta
                self.assertIn(key, meta)
                self.assertEqual(
                    [field for field in meta if field.startswith('cfr')], [key]
                )

    def test_stix21_every_template_relation_folds_back(self):
        self._check_every_template_relation_folds_back()

    def test_stix21_no_template_folds_two_relations_to_one_name(self):
        self._check_no_template_folds_two_relations_to_one_name()

    def test_stix21_static_custom_property_entries_agree_with_the_template(self):
        self._check_static_custom_property_entries_agree_with_the_template()

    def test_stix21_extension_property_names_read_as_custom_properties(self):
        from misp_stix_converter.tools.misp_object_templates import (
            _custom_property_name_from_extension)
        for name, field in (
                # The escape comes off: the prefix before an unusable rest
                ('misp_ip', 'x_misp_ip'), ('misp_id', 'x_misp_id'),
                ('misp_2fa_device_ip', 'x_misp_2fa_device_ip'),
                ('misp_extension_type', 'x_misp_extension_type'),
                ('misp_original_names', 'x_misp_original_names'),
                ('misp_windows_pebinary_ext', 'x_misp_windows_pebinary_ext'),
                ('misp_sections', 'x_misp_sections'),
                ('misp_values', 'x_misp_values'),
                # the trailing `_` after a typed suffix
                ('origin_temp_hex_', 'x_misp_origin_temp_hex'),
                ('payload_bin_', 'x_misp_payload_bin'),
                # and both
                ('misp__hex_', 'x_misp__hex'),
                # A prefix before a usable rest is part of the name
                ('misp_uuid', 'x_misp_misp_uuid'),
                ('knownmalicious', 'x_misp_knownmalicious'),
                ('ransomnotes_refs', 'x_misp_ransomnotes_refs'),
                # The ambiguity of the strip: relations spelled `misp-xy` or
                # `foo-hex-` the template does not know read back as `xy` and
                # `foo_hex`
                ('misp_xy', 'x_misp_xy'), ('foo_hex_', 'x_misp_foo_hex'),
                # The fixed MISP fields, read under their custom property
                ('filename', 'x_misp_filename'), ('url', 'x_misp_url'),
                ('malware_sample', 'x_misp_malware_sample'),
                ('attachment', 'x_misp_attachment'),
                ('opinion', 'x_misp_opinion'),
                ('author_ref', 'x_misp_author_ref')):
            with self.subTest(name=name):
                self.assertEqual(_custom_property_name_from_extension(name), field)

    def test_stix21_every_template_relation_reads_back_from_its_extension_name(self):
        # The strip runs before the template lookup, with no template: a
        # relation reads back as the template spells it only if the strip
        # leaves its fold as it is. None may fold to the prefix before a rest
        # the escape would prefix (`misp-id`), nor to a typed suffix followed
        # by `_`. No template pymisp ships has one, and an update bringing one
        # fails here.
        from misp_stix_converter.tools.misp_object_templates import (
            _custom_property_name_from_extension, _custom_property_name,
            _extension_property_name)
        relations = 0
        for name, attributes in _shipped_object_templates():
            for relation in attributes:
                self.assertEqual(
                    _custom_property_name_from_extension(
                        _extension_property_name(relation)
                    ),
                    _custom_property_name(relation),
                    f'{name}: {relation}'
                )
                relations += 1
        self.assertGreater(relations, 0)

    def test_stix21_extension_syntax_is_recognised_by_its_fixed_id_alone(self):
        # Neither the definitions a bundle carries, nor their version, nor
        # the extension type are read: the MISP property extension is the
        # fixed id as a key of `extensions`, and the event is the same
        from copy import deepcopy
        from misp_stix_converter import InternalSTIX2toMISPParser
        from stix2.parsing import dict_to_stix2
        bundle = json.loads(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_attack_pattern_object().serialize()
        )

        def convert(content):
            parser = InternalSTIX2toMISPParser()
            parser.load_stix_bundle(dict_to_stix2(content, allow_custom=True))
            parser.parse_stix_bundle()
            self.assertEqual(dict(parser.warnings), {})
            self.assertEqual(dict(parser.errors), {})
            return json.loads(parser.misp_event.to_json())

        def without_definitions(objects):
            objects[:] = [
                stix_object for stix_object in objects
                if stix_object['type'] != 'extension-definition'
            ]

        def another_version(objects):
            for stix_object in objects:
                if stix_object['type'] == 'extension-definition':
                    stix_object['version'] = '2.0.0'

        def another_extension_type(objects):
            objects[-1]['extensions'][MISP_PROPERTY_EXTENSION_ID]['extension_type'] = 'new-sdo'

        expected = convert(bundle)
        self.assertEqual(len(expected['Object'][0]['Attribute']), 7)
        for edit in (without_definitions, another_version, another_extension_type):
            with self.subTest(edit=edit.__name__):
                content = deepcopy(bundle)
                edit(content['objects'])
                self.assertEqual(convert(content), expected)

    def test_stix21_object_carrying_both_syntaxes(self):
        # Each syntax's values are read, and a name both carry takes the
        # extension's value, which is reported since the Export never writes
        # such an object
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_both_syntaxes_on_one_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        misp_object, = self.parser.misp_event.objects
        self.assertEqual(
            [
                (attribute.object_relation, attribute.value)
                for attribute in misp_object.attributes
            ],
            [
                ('name', 'Block traffic to PIVY C2 Server (10.10.10.10)'),
                (
                    'description',
                    'Block communication between the PIVY agents and the C2 Server'
                ),
                ('cost', 'High'), ('efficacy', 'High'), ('impact', 'Low')
            ]
        )
        warning, = self._reported_messages(self.parser.warnings)
        for text in (
                'course-of-action--2f8c3a1e-6b0d-4c4f-9a57-1e2d3c4b5a69',
                '"x_misp_cost"',
                f"extensions.'{MISP_PROPERTY_EXTENSION_ID}'.cost"):
            self.assertIn(text, warning)
        self.assertEqual(dict(self.parser.errors), {})

    def test_stix21_unknown_extension_property_is_named_as_the_bundle_spells_it(self):
        # The value is read under its translated name, escape stripped, but a
        # message names the property where and as the bundle carries it
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_unknown_extension_property()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        misp_object, = self.parser.misp_event.objects
        self.assertIn(
            ('text', 'xy', 'nobody knows'),
            [
                (attribute.type, attribute.object_relation, attribute.value)
                for attribute in misp_object.attributes
            ]
        )
        self._check_unknown_custom_property_warning(
            'course-of-action',
            f"extensions.'{MISP_PROPERTY_EXTENSION_ID}'.misp_xy", 'xy',
            self.parser.warnings
        )
        self.assertNotIn(
            'x_misp_xy',
            '\n'.join(self._reported_messages(self.parser.warnings))
        )

    def test_stix21_malformed_misp_extension_values_cost_the_object(self):
        # What a reader cannot read loses the object with the per-object
        # error naming the value, at load time for the values the loaders
        # read: nothing is salvaged from the object, and the others convert
        bundle = TestInternalSTIX21Bundles.get_bundle_with_malformed_misp_extension_values()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        errors = self._reported_messages(self.parser.errors)
        for object_id, name in (
                ('attack-pattern--7205da54-70de-4fa7-9b34-e14e63fe6787',
                 'prerequisites'),
                ('course-of-action--5d514ff9-ac30-4fb5-b9e7-3eb4a964451a',
                 'cost'),
                ('vulnerability--5e579975-e9cc-46c6-a6ad-1611a964451a',
                 'references'),
                ('identity--868037d5-d804-4f1d-8016-f296361f9c68',
                 'original_names'),
                ('threat-actor--11e17436-6ede-4733-8547-4ce0254ea19e',
                 'original_names'),
                ('opinion--e6039f2f-d705-41d0-859d-89845546cd7b', 'opinion'),
                ('opinion--c7d12059-6a07-4423-a82a-f3bceaae33c8',
                 'author_ref')):
            with self.subTest(object_id=object_id):
                error, = (error for error in errors if object_id in error)
                self.assertIn(
                    f"extensions.'{MISP_PROPERTY_EXTENSION_ID}'.{name}", error
                )
                if object_id.startswith('opinion--'):
                    self.assertTrue(
                        error.startswith(
                            'Error while loading the STIX object with id '
                            f'{object_id}'
                        )
                    )
        # An extension value stix2 refuses is set aside by the loader
        invalid_id = 'course-of-action--2f8c3a1e-6b0d-4c4f-9a57-1e2d3c4b5a69'
        self.assertEqual(list(self.parser.invalid_objects), [invalid_id])
        self._check_dangling_object_ref_error(invalid_id, self.parser.errors)
        self.assertEqual(self.parser.misp_event.objects, [])
        self.assertEqual(self.parser.misp_event.galaxies, [])
        attribute, = self.parser.misp_event.attributes
        self.assertEqual(attribute.value, '194.78.89.250')
        self.assertEqual(attribute.opinions, [])
        self.assertEqual(attribute.sightings, [])

    def test_stix21_malformed_nested_rooms_cost_the_object(self):
        # A room that is not a dictionary, a list included, a key that is no
        # decimal position, or one with a leading zero, a key past the end of
        # the STIX list, an item that is no dictionary, a PE room the object
        # has no PE extension for: each loses its Observed Data whole, with
        # the per-object error naming the room. The well-formed rooms convert.
        bundle = TestInternalSTIX21Bundles.get_bundle_with_malformed_nested_rooms()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        errors = self._reported_messages(self.parser.errors)
        self.assertEqual(len(errors), 9)
        path = f"extensions.'{MISP_PROPERTY_EXTENSION_ID}'"
        for object_uuid, room in (
                ('5d0e7c51-3a52-4b8e-9f4c-6b1e2a7d9c30', 'values'),
                ('e55f2fbc-a26d-4006-9e2c-05f7ac9eeb27', 'values'),
                ('1aed5f00-aa8a-402f-9dd2-e13bf7863c17', 'values'),
                ('9c3b1f7e-2d4a-4e6b-8a5c-0f1e2d3c4b5a', 'values'),
                ('2b4006b4-fb2c-4710-91c7-dedb41defde5', "values.'0'"),
                ('77e97057-c642-4d4b-a4d7-1032676f79da', 'windows_pebinary_ext'),
                ('71607fce-0c2c-4424-b6c1-a8a82b3e9efd',
                 'windows_pebinary_ext.sections'),
                ('c8f1e2d3-4b5a-4c6d-9e7f-1a2b3c4d5e6f',
                 'windows_pebinary_ext.sections'),
                ('41bc3219-36ea-43d8-9f88-fb84e65b954c', 'windows_pebinary_ext')):
            with self.subTest(room=room, object_uuid=object_uuid):
                error, = (
                    error for error in errors
                    if f'observed-data--{object_uuid}' in error
                )
                self.assertIn(f'{path}.{room}: ', error)
        self.assertEqual(
            [misp_object.name for misp_object in self.parser.misp_event.objects],
            ['file', 'pe', 'pe-section', 'pe-section', 'pe-section']
        )

    def test_stix21_misp_attribute_fields(self):
        # What a `misp-attribute` carries beyond the type, the value and the
        # category: a `to_ids` false where the type defaults to true, the
        # first and last seen times, and the payload of a malware sample
        # whose value holds an invalid MD5
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_misp_attribute_fields()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(dict(self.parser.errors), {})
        self.assertEqual(dict(self.parser.warnings), {})
        btc, sample = self.parser.misp_event.attributes
        self.assertEqual(
            (btc.uuid, btc.type, btc.category, btc.value, btc.comment),
            (
                'e4df1d69-b2a4-49f1-88d9-6ee4f14ac21b', 'btc',
                'Financial fraud', '1E38kt7ryhbRXUzbam6iQ6sd93VHUUdjEE',
                'Btc test attribute, not for detection'
            )
        )
        self.assertFalse(btc.to_ids)
        self.assertEqual(btc.first_seen, datetime(2020, 10, 25, 16, 22, tzinfo=timezone.utc))
        self.assertEqual(btc.last_seen, datetime(2020, 10, 26, 16, 22, tzinfo=timezone.utc))
        self.assertEqual(
            (sample.uuid, sample.type, sample.value, sample.comment),
            (
                '318e79a0-bd1a-4440-9224-84fc09c591bb', 'malware-sample',
                'oui|not an md5', 'Malware sample with an invalid MD5'
            )
        )
        self.assertTrue(sample.to_ids)
        self.assertEqual(sample.malware_filename, 'oui')
        with open(_TESTFILES_PATH / 'malware_sample.zip', 'rb') as f:
            self.assertEqual(sample.data.getvalue(), f.read())

    def test_stix21_misp_object_fields(self):
        # What a `misp-object` carries beyond its name, meta-category and
        # attributes: its comment, first and last seen times, and the same
        # on each attribute, with a `to_ids` false where the template
        # defaults to true
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_misp_object_fields()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(dict(self.parser.errors), {})
        self.assertEqual(dict(self.parser.warnings), {})
        misp_object, = self.parser.misp_event.objects
        self.assertEqual(misp_object.uuid, '881c81c9-2b7d-4153-83e1-920eac498691')
        self.assertEqual(misp_object.comment, 'Bank account of the threat actor')
        self.assertEqual(
            misp_object.first_seen, datetime(2020, 10, 25, 16, 22, tzinfo=timezone.utc)
        )
        self.assertEqual(
            misp_object.last_seen, datetime(2020, 10, 26, 16, 22, tzinfo=timezone.utc)
        )
        iban, swift = misp_object.attributes
        self.assertEqual(
            (iban.uuid, iban.object_relation, iban.category, iban.comment),
            (
                '47043984-78a5-453d-b229-6ef50249393e', 'iban',
                'Financial fraud', 'IBAN, not for detection'
            )
        )
        self.assertFalse(iban.to_ids)
        self.assertEqual(iban.first_seen, datetime(2020, 10, 25, 18, 22, tzinfo=timezone.utc))
        self.assertEqual(iban.last_seen, datetime(2020, 10, 26, 14, 22, tzinfo=timezone.utc))
        self.assertEqual(
            (swift.uuid, swift.object_relation, swift.value),
            ('a10053eb-5f8c-4035-88be-76568cc4cc4f', 'swift', 'CTBKLUPP')
        )
        self.assertTrue(swift.to_ids)

    def test_stix21_misp_galaxy_cluster_fields(self):
        # A galaxy MISP does not ship takes the description the bundle gives
        # it, a shipped one keeps its own. The cluster's description is read
        # as written, and its meta keys spelled back from the channel
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_misp_galaxy_cluster_fields()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(dict(self.parser.errors), {})
        self.assertEqual(dict(self.parser.warnings), {})
        galaxies = {galaxy.type: galaxy for galaxy in self.parser.misp_event.galaxies}
        self.assertEqual(sorted(galaxies), ['herbal-tea', 'tea-matrix'])
        herbal_tea = galaxies['herbal-tea']
        self.assertEqual(
            (herbal_tea.name, herbal_tea.description),
            ('Herbal Tea', 'Infusions that are no tea')
        )
        cluster, = herbal_tea.clusters
        self.assertEqual(
            (cluster.uuid, cluster.type, cluster.value, cluster.description),
            (
                '1f0ee241-12df-4cca-b612-dcd483765f52', 'herbal-tea',
                'Rooibos', 'Red bush | from the Cederberg'
            )
        )
        self.assertEqual(
            cluster.meta,
            {
                'kill_chain': ['herbal-tea:red', 'herbal-tea:caffeine-free'],
                'origin:Temp.Hex': 'South Africa', 'supported': 'Yes'
            }
        )
        tea_matrix = galaxies['tea-matrix']
        self.assertEqual(
            (tea_matrix.name, tea_matrix.description),
            ('Tea Matrix', 'Tea Matrix')
        )
        self.assertEqual(tea_matrix.clusters[0].description, 'Milk in tea')

    def test_stix21_unknown_original_names_entry_on_a_misp_galaxy_cluster(self):
        # The channel of a `misp-galaxy-cluster` spells its meta keys: an
        # entry naming none is reported as the bundle spells the channel
        from misp_stix_converter import InternalSTIX2toMISPParser
        from stix2.parsing import dict_to_stix2
        content = json.loads(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_misp_galaxy_cluster_fields().serialize()
        )
        cluster_id = 'misp-galaxy-cluster--1f0ee241-12df-4cca-b612-dcd483765f52'
        for stix_object in content['objects']:
            if stix_object['id'] == cluster_id:
                stix_object['original_names']['never-written'] = 'Never Written'
        parser = InternalSTIX2toMISPParser()
        parser.load_stix_bundle(dict_to_stix2(content, allow_custom=True))
        parser.parse_stix_bundle()
        warning, = self._reported_messages(parser.warnings)
        for text in ('Ignored the original_names entry', '"never-written"', cluster_id):
            self.assertIn(text, warning)
        cluster, = (
            cluster for galaxy in parser.misp_event.galaxies
            for cluster in galaxy.clusters if cluster.value == 'Rooibos'
        )
        self.assertIn('origin:Temp.Hex', cluster.meta)
        self.assertNotIn('Never Written', cluster.meta)
        self.assertEqual(dict(parser.errors), {})

    def test_stix21_unreadable_original_names_cost_the_misp_galaxy_cluster(self):
        # A channel that is no dictionary spells no meta key: the cluster is
        # lost with the per-object error naming it, and nothing is read from
        # the channel on the way. The export registers the type, whose class
        # refuses such a channel as the object loads
        from misp_stix_converter import InternalSTIX2toMISPParser
        from misp_stix_converter.tools.stix2_loading_helpers import (
            load_stix2_content)
        content = json.loads(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_misp_galaxy_cluster_fields().serialize()
        )
        cluster_id = 'misp-galaxy-cluster--1f0ee241-12df-4cca-b612-dcd483765f52'
        for stix_object in content['objects']:
            if stix_object['id'] == cluster_id:
                stix_object['original_names'] = 'origin:Temp.Hex'
        parser = InternalSTIX2toMISPParser()
        parser.load_stix_bundle(load_stix2_content(content))
        parser.parse_stix_bundle()
        self.assertEqual(dict(parser.warnings), {})
        error, = self._reported_messages(parser.errors)
        self.assertIn(cluster_id, error)
        self.assertEqual(
            [galaxy.type for galaxy in parser.misp_event.galaxies],
            ['tea-matrix']
        )

    def test_stix21_unknown_properties_on_misp_types_are_ignored(self):
        # The `misp-*` types leave out what MISP keeps of a record beyond its
        # content: a property they do not define is not read, and not
        # reported, as an unknown `x_misp_*` property on `x-misp-attribute`
        bundle = TestInternalSTIX21Bundles.get_bundle_with_misp_types_with_unknown_properties()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(dict(self.parser.errors), {})
        self.assertEqual(dict(self.parser.warnings), {})
        event = self.parser.misp_event
        attribute, = event.attributes
        self.assertEqual(attribute.uuid, 'e4df1d69-b2a4-49f1-88d9-6ee4f14ac21b')
        self.assertFalse(attribute.disable_correlation)
        misp_object, = event.objects
        self.assertNotEqual(
            getattr(misp_object, 'template_uuid', None),
            '0cfa3a87-eb53-495f-9a5d-db12154cbb63'
        )
        for misp_layer in (attribute, misp_object):
            self.assertNotEqual(getattr(misp_layer, 'distribution', None), 3)
        cluster = event.galaxies[0].clusters[0]
        for field in ('source', 'authors', 'version'):
            self.assertNotIn(field, cluster.to_dict())

    def test_stix21_identity_authoring_only_definitions_converts_to_nothing(self):
        # The MISP Project identity authors the MISP Extension definitions
        # and nothing else: in a collection with no Report, whose identities
        # convert, it is no content and reports nothing, and the creator of
        # the content stays the producer
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_no_report()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(dict(self.parser.errors), {})
        self.assertIn(
            'misp-galaxy:producer="MISP-Project"',
            [tag.name for tag in self.parser.misp_event.tags]
        )

    def test_stix21_organisation_sharing_the_misp_project_uuid(self):
        # An organisation sharing the MISP Project uuid authors the content
        # and the MISP Extension definitions: it is the creator of its event,
        # as any organisation is, in an event and in a collection
        from misp_stix_converter import InternalSTIX2toMISPParser
        for report in (True, False):
            with self.subTest(report=report):
                bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_misp_project_organisation(
                    report=report
                )
                parser = InternalSTIX2toMISPParser()
                parser.load_stix_bundle(bundle)
                parser.parse_stix_bundle()
                self.assertEqual(dict(parser.errors), {})
                event = parser.misp_event
                self.assertIn(
                    'misp-galaxy:producer="CIRCL"',
                    [tag.name for tag in event.tags]
                )
                self.assertEqual(event.objects, [])
                self.assertEqual(len(event.attributes), 6)

    def test_stix21_bundle_with_tlp_1_0_markings(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_tlp_1_0_markings()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self._check_tlp_marking_tags(event.attributes, TLP_1_0_EXPECTED_TAGS)

    def test_stix21_bundle_with_tlp_2_0_markings(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_tlp_2_0_markings()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self._check_tlp_marking_tags(event.attributes, TLP_2_0_EXPECTED_TAGS)

    def test_stix21_bundle_with_AS_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_AS_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, autonomous_system, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        object_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self._assert_multiple_equal(
            attribute.uuid, object_ref.split('--')[1],
            autonomous_system.id.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.type, 'AS')
        self.assertEqual(attribute.value, f'AS{autonomous_system.number}')
        self.assertTrue(attribute.to_ids)

    def test_stix21_bundle_with_AS_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_AS_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'AS')
        self.assertEqual(attribute.value, f'AS{self._get_pattern_value(pattern[1:-1])}')
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_AS_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_AS_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, autonomous_system = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        object_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self._assert_multiple_equal(
            attribute.uuid, object_ref.split('--')[1],
            autonomous_system.id.split('--')[1]
        )
        self.assertEqual(attribute.type, 'AS')
        self.assertEqual(attribute.value, f'AS{autonomous_system.number}')
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, autonomous_system]
        )

    def test_stix21_bundle_with_and_in_attachment_indicator_attribute_value(self):
        # An attachment with no data, its name compared alone
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_bundle_with_attachment_indicator_attribute_without_data(),
            'attachment.test'
        )

    def test_stix21_bundle_with_and_in_github_username_indicator_attribute_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_bundle_with_github_username_indicator_attribute(),
            'chrisr3d'
        )

    def test_stix21_bundle_with_and_in_hash_composite_indicator_attribute_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_bundle_with_hash_composite_indicator_attributes(),
            'filename1'
        )

    def test_stix21_bundle_with_and_in_ip_port_indicator_attribute_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_bundle_with_ip_port_indicator_attributes(),
            '1.2.3.4'
        )

    def test_stix21_bundle_with_and_in_malware_sample_indicator_attribute_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_bundle_with_malware_sample_indicator_attribute(),
            'oui'
        )

    def test_stix21_bundle_with_and_in_regkey_value_indicator_attribute_value(self):
        # The key, as the pattern escapes it
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_bundle_with_regkey_value_indicator_attribute(),
            r'HKLM\\Software\\mthjk'
        )

    def test_stix21_bundle_with_attachment_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_attachment_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, observed_data, file_observable, artifact_observable,
         indicator, relationship) = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        file_ref, artifact_ref = self._check_observed_data_attribute(attribute, observed_data)
        self._assert_multiple_equal(
            attribute.uuid, file_observable.id.split('--')[1],
            file_ref.split('--')[1], artifact_observable.id.split('--')[1],
            artifact_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.type, 'attachment')
        self.assertEqual(attribute.value, file_observable.name)
        self.assertEqual(self._get_data_value(attribute.data), artifact_observable.payload_bin)
        self.assertTrue(attribute.to_ids)

    def test_stix21_bundle_with_attachment_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_attachment_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'attachment')
        name_pattern, data_pattern = pattern[1:-1].split(' AND ')
        self.assertEqual(attribute.value, self._get_pattern_value(name_pattern))
        self.assertEqual(
            self._get_data_value(attribute.data),
            self._get_pattern_value(data_pattern)
        )
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_attachment_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_attachment_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, file_observable, artifact_observable = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        file_ref, artifact_ref = self._check_observed_data_attribute(attribute, observed_data)
        self._assert_multiple_equal(
            attribute.uuid, file_observable.id.split('--')[1],
            file_ref.split('--')[1], artifact_observable.id.split('--')[1],
            artifact_ref.split('--')[1]
        )
        self.assertEqual(attribute.type, 'attachment')
        self.assertEqual(attribute.value, file_observable.name)
        self.assertEqual(self._get_data_value(attribute.data), artifact_observable.payload_bin)
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, file_observable, artifact_observable]
        )

    def test_stix21_bundle_with_campaign_name_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_campaign_name_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, campaign = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_campaign_name_attribute(attribute, campaign)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), campaign=campaign
        )

    def _check_bundle_with_custom_attributes(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *custom_attributes = self._bundle_objects(bundle)
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), len(custom_attributes))
        for attribute, custom_attribute in zip(attributes, custom_attributes):
            self._check_custom_attribute(attribute, custom_attribute)

    def test_stix21_bundle_with_custom_attributes(self):
        self._check_bundle_with_custom_attributes(
            TestInternalSTIX21Bundles.get_bundle_with_custom_attributes()
        )

    def test_stix21_bundle_with_custom_attributes_extension_syntax(self):
        self._check_bundle_with_custom_attributes(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_custom_attributes()
        )

    def test_stix21_bundle_with_domain_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_domain_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, domain, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        object_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self._assert_multiple_equal(
            attribute.uuid, object_ref.split("--")[1],
            domain.id.split("--")[1], indicator.id.split("--")[1]
        )
        self.assertEqual(attribute.type, "domain")
        self.assertEqual(attribute.value, domain.value)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, domain, indicator, relationship]
        )

    def test_stix21_bundle_with_domain_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_domain_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'domain')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_domain_ip_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_domain_ip_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, domain, address, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        domain_ref, address_ref = self._check_observed_data_attribute(attribute, observed_data)
        self._assert_multiple_equal(
            attribute.uuid, domain.id.split('--')[1],
            domain_ref.split('--')[1], address.id.split('--')[1],
            address_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.type, 'domain|ip')
        self.assertEqual(attribute.value, f'{domain.value}|{address.value}')
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, domain, address, indicator, relationship]
        )

    def test_stix21_bundle_with_domain_ip_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_domain_ip_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'domain|ip')
        domain, address = pattern[1:-1].split(' AND ')
        self.assertEqual(
            attribute.value,
            f'{self._get_pattern_value(domain)}|{self._get_pattern_value(address)}'
        )
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_domain_ip_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_domain_ip_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, domain, address = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        domain_ref, address_ref = self._check_observed_data_attribute(attribute, observed_data)
        self._assert_multiple_equal(
            attribute.uuid, domain.id.split('--')[1],
            domain_ref.split('--')[1], address.id.split('--')[1],
            address_ref.split('--')[1]
        )
        self.assertEqual(attribute.type, 'domain|ip')
        self.assertEqual(attribute.value, f'{domain.value}|{address.value}')
        self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_domain_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_domain_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, domain = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        object_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self._assert_multiple_equal(
            attribute.uuid, object_ref.split('--')[1], domain.id.split('--')[1]
        )
        self.assertEqual(attribute.type, 'domain')
        self.assertEqual(attribute.value, domain.value)
        self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_email_attachment_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_attachment_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, observed_data, email_message, file_observable,
         indicator, relationship) = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref, file_ref = self._check_observed_data_attribute(attribute, observed_data)
        self.assertEqual(attribute.type, 'email-attachment')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1], file_observable.id.split('--')[1],
            file_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self._assert_multiple_equal(
            attribute.value, file_observable.name,
            email_message.body_multipart[0]['content_disposition'].split('=')[1].strip("'")
        )
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), observed_data=[
                observed_data, email_message, file_observable, indicator, relationship
            ]
        )

    def test_stix21_bundle_with_email_attachment_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_attachment_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-attachment')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_email_attachment_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_attachment_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_message, file_observable = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref, file_ref = self._check_observed_data_attribute(attribute, observed_data)
        self.assertEqual(attribute.type, 'email-attachment')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1], file_observable.id.split('--')[1],
            file_ref.split('--')[1]
        )
        self._assert_multiple_equal(
            attribute.value, file_observable.name,
            email_message.body_multipart[0]['content_disposition'].split('=')[1].strip("'")
        )
        self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_email_object_with_screenshot_observable_object_extension_syntax(self):
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_email_object_with_screenshot_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, _, _, file_observable, artifact = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self.assertEqual(misp_object.name, 'email')
        _, attachment, screenshot = misp_object.attributes
        self.assertEqual(attachment.uuid, file_observable.id.split('--')[1])
        self.assertEqual(attachment.type, 'email-attachment')
        self.assertEqual(attachment.object_relation, 'attachment')
        self.assertEqual(attachment.value, file_observable.name)
        self.assertEqual(screenshot.uuid, artifact.id.split('--')[1])
        self.assertEqual(screenshot.type, 'attachment')
        self.assertEqual(screenshot.object_relation, 'screenshot')
        self.assertEqual(
            screenshot.value, self._custom_value(artifact, 'x_misp_filename')
        )
        self.assertEqual(
            self._get_data_value(screenshot.data), artifact.payload_bin
        )

    def test_stix21_bundle_with_email_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_address, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        address_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'email')
        self._assert_multiple_equal(
            attribute.uuid, email_address.id.split('--')[1],
            address_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.value, email_address.value)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, email_address, indicator, relationship]
        )

    def test_stix21_bundle_with_email_body_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_body_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_message, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'email-body')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.value, email_message.body)
        self.assertTrue(attribute.to_ids)

    def test_stix21_bundle_with_email_body_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_body_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-body')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_email_body_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_body_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_message = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'email-body')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, email_message.body)
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, email_message]
        )

    def test_stix21_bundle_with_email_destination_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_destination_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, observed_data, email_message, email_address,
        indicator, relationship) = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref, address_ref = self._check_observed_data_attribute(attribute, observed_data)
        self.assertEqual(attribute.type, 'email-dst')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1], email_address.id.split('--')[1],
            address_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.value, email_address.value)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), observed_data=[
                observed_data, email_message, email_address, indicator, relationship
            ]
        )

    def test_stix21_bundle_with_email_destination_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_destination_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-dst')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_email_destination_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_destination_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_message, email_address = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref, address_ref = self._check_observed_data_attribute(attribute, observed_data)
        self.assertEqual(attribute.type, 'email-dst')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1], email_address.id.split('--')[1],
            address_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, email_address.value)
        self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_email_header_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_header_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_message, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, "email-header")
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split("--")[1], message_ref.split("--")[1]
        )
        self.assertEqual(attribute.value, email_message.received_lines[0])
        self.assertTrue(attribute.to_ids)

    def test_stix21_bundle_with_email_header_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_header_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-header')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_email_header_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_header_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_message = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'email-header')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, email_message.received_lines[0])
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, email_message]
        )

    def test_stix21_bundle_with_email_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_email_message_id_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_message_id_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_message, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'email-message-id')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.value, email_message.message_id)
        self.assertTrue(attribute.to_ids)

    def test_stix21_bundle_with_email_message_id_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_message_id_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-message-id')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_email_message_id_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_message_id_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_message = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'email-message-id')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, email_message.message_id)
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, email_message]
        )

    def test_stix21_bundle_with_email_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_address = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        address_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'email')
        self._assert_multiple_equal(
            attribute.uuid, email_address.id.split('--')[1],
            address_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, email_address.value)
        self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_email_reply_to_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_reply_to_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_message, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, "email-reply-to")
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split("--")[1],
            message_ref.split("--")[1], indicator.id.split("--")[1]
        )
        self.assertEqual(
            attribute.value, email_message.additional_header_fields["Reply-To"]
        )
        self.assertTrue(attribute.to_ids)

    def test_stix21_bundle_with_email_reply_to_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_reply_to_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-reply-to')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_email_reply_to_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_reply_to_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_message = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'email-reply-to')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, email_message.additional_header_fields['Reply-To'])
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, email_message]
        )

    def test_stix21_bundle_with_email_source_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_source_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, observed_data, email_message, email_address,
         indicator, relationship) = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref, address_ref = self._check_observed_data_attribute(attribute, observed_data)
        self.assertEqual(attribute.type, 'email-src')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1], email_address.id.split('--')[1],
            address_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.value, email_address.value)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute = json.loads(attribute.to_json()),
            observed_data=[observed_data, email_message, email_address, indicator, relationship]
        )

    def test_stix21_bundle_with_email_source_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_source_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-src')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_email_source_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_source_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_message, email_address = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref, address_ref = self._check_observed_data_attribute(attribute, observed_data)
        self.assertEqual(attribute.type, 'email-src')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1], email_address.id.split('--')[1],
            address_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, email_address.value)
        self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_email_subject_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_subject_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_message, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'email-subject')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.value, email_message.subject)
        self.assertTrue(attribute.to_ids)

    def test_stix21_bundle_with_email_subject_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_subject_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-subject')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_email_subject_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_subject_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_message = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'email-subject')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, email_message.subject)
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, email_message]
        )

    def test_stix21_bundle_with_email_x_mailer_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_x_mailer_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_message, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'email-x-mailer')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.value, email_message.additional_header_fields['X-Mailer'])
        self.assertTrue(attribute.to_ids)

    def test_stix21_bundle_with_email_x_mailer_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_x_mailer_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-x-mailer')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_email_x_mailer_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_email_x_mailer_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, email_message = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        message_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'email-x-mailer')
        self._assert_multiple_equal(
            attribute.uuid, email_message.id.split('--')[1],
            message_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, email_message.additional_header_fields['X-Mailer'])
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, email_message]
        )

    def test_stix21_bundle_with_filename_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_filename_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, file_object, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        file_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'filename')
        self._assert_multiple_equal(
            attribute.uuid, file_object.id.split('--')[1],
            file_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.value, file_object.name)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, file_object, indicator, relationship]
        )

    def test_stix21_bundle_with_filename_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_filename_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'filename')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_filename_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_filename_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, file_object = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        file_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'filename')
        self._assert_multiple_equal(
            attribute.uuid, file_object.id.split('--')[1],
            file_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, file_object.name)
        self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_github_username_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_github_username_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, user_account, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        account_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'github-username')
        self._assert_multiple_equal(
            attribute.uuid, user_account.id.split('--')[1],
            account_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.value, user_account.account_login)
        self.assertTrue(attribute.to_ids)

    def test_stix21_bundle_with_github_username_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_github_username_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'github-username')
        self.assertEqual(
            attribute.value,
            self._get_pattern_value(pattern[1:-1].split(' AND ')[1])
        )
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_github_username_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_github_username_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, user_account = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        account_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'github-username')
        self._assert_multiple_equal(
            attribute.uuid, user_account.id.split('--')[1],
            account_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, user_account.account_login)
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, user_account]
        )

    def test_stix21_bundle_with_hash_composite_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_hash_composite_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *stix_objects = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 18)
        grouped_objects = [stix_objects[i:i + 4] for i in range(0, len(stix_objects), 4)]
        for attribute, objects in zip(attributes, grouped_objects):
            observed_data, observable, indicator, relationship = objects
            object_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
            self._assert_multiple_equal(
                attribute.uuid, object_ref.split('--')[1],
                observable.id.split('--')[1], indicator.id.split('--')[1]
            )
            filename, hash_value = attribute.value.split('|')
            hash_type = self.hash_types_mapping(attribute.type.split('|')[1])
            self.assertEqual(filename, observable.name)
            self.assertEqual(
                hash_value, observable.hashes.get(
                    hash_type, observable.hashes.get(hash_type.replace('-', ''))
                )
            )
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()),
                observed_data=[observed_data, observable, indicator, relationship]
            )

    def test_stix21_bundle_with_hash_composite_indicator_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_hash_composite_indicator_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *indicators = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 18)
        for attribute, indicator in zip(attributes, indicators):
            pattern = self._check_indicator_attribute(attribute, indicator)
            filename, hash_value = attribute.value.split('|')
            filename_pattern, hash_pattern = pattern[1:-1].split(' AND ')
            self.assertEqual(filename, self._get_pattern_value(filename_pattern))
            self.assertEqual(hash_value, self._get_pattern_value(hash_pattern))
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_hash_composite_observable_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_hash_composite_observable_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *observables = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 18)
        for attribute, observed_data, observable in zip(attributes, observables[::2], observables[1::2]):
            object_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
            self._assert_multiple_equal(
                attribute.uuid, object_ref.split('--')[1],
                observable.id.split('--')[1]
            )
            filename, hash_value = attribute.value.split('|')
            hash_type = self.hash_types_mapping(attribute.type.split('|')[1])
            self.assertEqual(filename, observable.name)
            self.assertEqual(
                hash_value, observable.hashes.get(
                    hash_type, observable.hashes.get(hash_type.replace('-', ''))
                )
            )
            self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_hash_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_hash_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *stix_objects = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 19)
        grouped_objects = [stix_objects[i:i + 4] for i in range(0, len(stix_objects), 4)]
        for attribute, objects in zip(attributes, grouped_objects):
            observed_data, observable, indicator, relationship = objects
            object_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
            self._assert_multiple_equal(
                attribute.uuid, object_ref.split('--')[1],
                observable.id.split('--')[1], indicator.id.split('--')[1]
            )
            hash_type = self.hash_types_mapping(attribute.type)
            self.assertEqual(
                attribute.value, observable.hashes.get(
                    hash_type, observable.hashes.get(hash_type.replace('-', ''))
                )
            )
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()),
                observed_data=[observed_data, observable, indicator, relationship]
            )

    def test_stix21_bundle_with_hash_indicator_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_hash_indicator_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *indicators = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 19)
        for attribute, indicator in zip(attributes, indicators):
            pattern = self._check_indicator_attribute(attribute, indicator)
            self.assertEqual(attribute['value'], self._get_pattern_value(pattern[1:-1]))
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_hash_observable_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_hash_observable_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *observables = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 19)
        for attribute, observed_data, observable in zip(attributes, observables[::2], observables[1::2]):
            object_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
            self._assert_multiple_equal(
                attribute.uuid, object_ref.split('--')[1],
                observable.id.split('--')[1]
            )
            hash_type = self.hash_types_mapping(attribute.type)
            self.assertEqual(
                attribute.value, observable.hashes.get(
                    hash_type, observable.hashes.get(hash_type.replace('-', ''))
                )
            )
            self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_hostname_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_hostname_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, domain, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        domain_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'hostname')
        self._assert_multiple_equal(
            attribute.uuid, domain.id.split('--')[1],
            domain_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.value, domain.value)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, domain, indicator, relationship]
        )

    def test_stix21_bundle_with_hostname_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_hostname_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'hostname')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_hostname_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_hostname_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, domain = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        domain_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'hostname')
        self._assert_multiple_equal(
            attribute.uuid, domain.id.split('--')[1], domain_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, domain.value)
        self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_hostname_port_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_hostname_port_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, domain, network, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        domain_ref, network_ref = self._check_observed_data_attribute(attribute, observed_data)
        self.assertEqual(attribute.type, 'hostname|port')
        self._assert_multiple_equal(
            attribute.uuid, domain.id.split('--')[1],
            domain_ref.split('--')[1], network.id.split('--')[1],
            network_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.value, f'{domain.value}|{network.dst_port}')
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, domain, network, indicator, relationship]
        )

    def test_stix21_bundle_with_hostname_port_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_hostname_port_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'hostname|port')
        hostname_pattern, port_pattern = pattern[1:-1].split(' AND ')
        hostname_value = self._get_pattern_value(hostname_pattern)
        port_value = self._get_pattern_value(port_pattern)
        self.assertEqual(attribute.value, f'{hostname_value}|{port_value}')
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_hostname_port_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_hostname_port_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, domain, network = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        domain_ref, network_ref = self._check_observed_data_attribute(attribute, observed_data)
        self.assertEqual(attribute.type, 'hostname|port')
        self._assert_multiple_equal(
            attribute.uuid, domain.id.split('--')[1], domain_ref.split('--')[1],
            network.id.split('--')[1], network_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, f'{domain.value}|{network.dst_port}')
        self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_http_indicator_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_http_indicator_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *indicators = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 2)
        types = ('http-method', 'user-agent')
        for attribute, indicator, attribute_type in zip(attributes, indicators, types):
            pattern = self._check_indicator_attribute(attribute, indicator)
            self.assertEqual(attribute.type, attribute_type)
            self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_ip_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_ip_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *stix_objects = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 2)
        grouped_objects = [stix_objects[i:i+5] for i in range(0, len(stix_objects), 5)]
        for attribute, objects in zip(attributes, grouped_objects):
            observed_data, network, address, indicator, relationship = objects
            network_ref, address_ref = self._check_observed_data_attribute(attribute, observed_data)
            self._assert_multiple_equal(
                attribute.uuid, network.id.split('--')[1],
                network_ref.split('--')[1], address.id.split('--')[1],
                address_ref.split('--')[1], indicator.id.split('--')[1]
            )
            feature = attribute.type.split('-')[1]
            self.assertTrue(hasattr(network, f"{feature}_ref"))
            self.assertEqual(attribute.value, address.value)
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()),
                observed_data=[observed_data, network, address, indicator, relationship]
            )

    def test_stix21_bundle_with_ip_indicator_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_ip_indicator_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *indicators = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 2)
        for attribute, indicator in zip(attributes, indicators):
            pattern = self._check_indicator_attribute(attribute, indicator)[1:-1].split(' AND ')[1]
            identifier, value = pattern.split(' = ')
            self.assertEqual(attribute.type, f"ip-{identifier.split(':')[1].split('_')[0]}")
            self.assertEqual(attribute.value, value.strip("'"))
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_ip_observable_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_ip_observable_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *observables = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 2)
        for attribute, observed_data, network, address in zip(attributes, *[iter(observables)]*3):
            network_ref, address_ref = self._check_observed_data_attribute(attribute, observed_data)
            self._assert_multiple_equal(
                attribute.uuid, network.id.split('--')[1],
                network_ref.split('--')[1], address.id.split('--')[1],
                address_ref.split('--')[1]
            )
            feature = attribute.type.split('-')[1]
            self.assertTrue(hasattr(network, f"{feature}_ref"))
            self.assertEqual(attribute.value, address.value)
            self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_ip_port_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_ip_port_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *stix_objects = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 2)
        grouped_objects = [stix_objects[i:i+5] for i in range(0, len(stix_objects), 5)]
        for attribute, objects in zip(attributes, grouped_objects):
            observed_data, network, address, indicator, relationship = objects
            network_ref, address_ref = self._check_observed_data_attribute(attribute, observed_data)
            self._assert_multiple_equal(
                attribute.uuid, network.id.split('--')[1],
                network_ref.split('--')[1], address.id.split('--')[1],
                address_ref.split('--')[1], indicator.id.split('--')[1]
            )
            feature = attribute.type.split('|')[0].split('-')[1]
            ip_value, port_value = attribute.value.split('|')
            self.assertEqual(ip_value, address.value)
            self.assertEqual(int(port_value), getattr(network, f'{feature}_port'))
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()),
                observed_data=[observed_data, network, address, indicator, relationship]
            )

    def test_stix21_bundle_with_ip_port_indicator_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_ip_port_indicator_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *indicators = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 2)
        for attribute, indicator in zip(attributes, indicators):
            pattern = self._check_indicator_attribute(attribute, indicator)
            ip_pattern, port_pattern = pattern[1:-1].split(' AND ')[1:]
            ip_identifier, ip_value = ip_pattern.split(' = ')
            port_identifier, port_value = port_pattern.split(' = ')
            self._assert_multiple_equal(
                attribute.type,
                f"ip-{ip_identifier.split(':')[1].split('_')[0]}|port",
                f"ip-{port_identifier.split(':')[1].split('_')[0]}|port"
            )
            self.assertEqual(
                attribute.value,
                "%s|%s" % (ip_value.strip("'"), port_value.strip("'"))
            )
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_ip_port_observable_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_ip_port_observable_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *observables = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 2)
        for attribute, observed_data, network, address in zip(attributes, *[iter(observables)]*3):
            network_ref, address_ref = self._check_observed_data_attribute(attribute, observed_data)
            self._assert_multiple_equal(
                attribute.uuid, network.id.split('--')[1],
                network_ref.split('--')[1], address.id.split('--')[1],
                address_ref.split('--')[1]
            )
            feature = attribute.type.split('|')[0].split('-')[1]
            ip_value, port_value = attribute.value.split('|')
            self.assertEqual(ip_value, address.value)
            self.assertEqual(int(port_value), getattr(network, f'{feature}_port'))
            self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_mac_address_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_mac_address_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, mac_address, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        mac_address_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'mac-address')
        self._assert_multiple_equal(
            attribute.uuid, mac_address.id.split('--')[1],
            mac_address_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.value, mac_address.value)
        self.assertTrue(attribute.to_ids)

    def test_stix21_bundle_with_mac_address_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_mac_address_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'mac-address')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_mac_address_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_mac_address_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, mac_address = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        mac_address_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'mac-address')
        self._assert_multiple_equal(
            attribute.uuid, mac_address.id.split('--')[1],
            mac_address_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, mac_address.value)
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, mac_address]
        )

    def test_stix21_bundle_with_malware_sample_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_malware_sample_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, file_object, artifact, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        file_ref, artifact_ref = self._check_observed_data_attribute(attribute, observed_data)
        self.assertEqual(attribute.type, 'malware-sample')
        self._assert_multiple_equal(
            attribute.uuid, file_object.id.split('--')[1],
            file_ref.split('--')[1], artifact.id.split('--')[1],
            artifact_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.value, f"{file_object.name}|{file_object.hashes['MD5']}")
        self.assertEqual(self._get_data_value(attribute.data), artifact.payload_bin)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, file_object, artifact, indicator, relationship]
        )

    def test_stix21_bundle_with_malware_sample_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_malware_sample_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'malware-sample')
        filename_pattern, md5_pattern, data_pattern, *_ = pattern[1:-1].split(' AND ')
        filename_value = self._get_pattern_value(filename_pattern)
        md5_value = self._get_pattern_value(md5_pattern)
        self.assertEqual(attribute.value, f'{filename_value}|{md5_value}')
        self.assertEqual(
            self._get_data_value(attribute.data),
            self._get_pattern_value(data_pattern)
        )
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_malware_sample_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_malware_sample_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, file_object, artifact = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        file_ref, artifact_ref = self._check_observed_data_attribute(attribute, observed_data)
        self.assertEqual(attribute.type, 'malware-sample')
        self._assert_multiple_equal(
            attribute.uuid, file_object.id.split('--')[1],
            file_ref.split('--')[1], artifact.id.split('--')[1],
            artifact_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, f"{file_object.name}|{file_object.hashes['MD5']}")
        self.assertEqual(self._get_data_value(attribute.data), artifact.payload_bin)
        self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_mutex_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_mutex_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, mutex, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        mutex_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'mutex')
        self._assert_multiple_equal(
            attribute.uuid, mutex.id.split('--')[1],
            mutex_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.value, mutex.name)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, mutex, indicator, relationship]
        )

    def test_stix21_bundle_with_mutex_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_mutex_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'mutex')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_mutex_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_mutex_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, mutex = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        mutex_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'mutex')
        self._assert_multiple_equal(
            attribute.uuid, mutex.id.split('--')[1], mutex_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, mutex.name)
        self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_patterning_language_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_patterning_language_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, sigma_indicator, snort_indicator,
         suricata_indicator, yara_indicator) = bundle.objects
        sigma, snort, suricata, yara = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self._check_patterning_language_attribute(sigma, sigma_indicator)
        self._populate_documentation(
            attribute=json.loads(sigma.to_json()), stix=sigma_indicator
        )
        self._check_patterning_language_attribute(snort, snort_indicator)
        self._populate_documentation(
            attribute=json.loads(snort.to_json()), stix=snort_indicator
        )
        self._check_patterning_language_attribute(suricata, suricata_indicator)
        self._populate_documentation(
            attribute=json.loads(suricata.to_json()), stix=suricata_indicator
        )
        self._check_patterning_language_attribute(yara, yara_indicator)
        self._populate_documentation(
            attribute=json.loads(yara.to_json()), stix=yara_indicator
        )

    def test_stix21_bundle_with_port_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_port_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'port')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_regkey_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_regkey_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, registry_key, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        registry_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'regkey')
        self._assert_multiple_equal(
            attribute.uuid, registry_key.id.split('--')[1],
            registry_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(attribute.value, registry_key.key)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, registry_key, indicator, relationship]
        )

    def test_stix21_bundle_with_regkey_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_regkey_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'regkey')
        # The pattern's escapes taken off
        self.assertEqual(attribute.value, 'HKLM\\Software\\mthjk')
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_regkey_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_regkey_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, registry_key = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        registry_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'regkey')
        self._assert_multiple_equal(
            attribute.uuid, registry_key.id.split('--')[1],
            registry_ref.split('--')[1]
        )
        self.assertEqual(attribute.value, registry_key.key)
        self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_regkey_value_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_regkey_value_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, registry_key, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        registry_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'regkey|value')
        self._assert_multiple_equal(
            attribute.uuid, registry_key.id.split('--')[1],
            registry_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(
            attribute.value,
            f"{registry_key.key}|{registry_key['values'][0].data}"
        )
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, registry_key, indicator, relationship]
        )

    def test_stix21_bundle_with_regkey_value_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_regkey_value_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'regkey|value')
        # The pattern's escapes taken off, the `%` ones included
        self.assertEqual(
            attribute.value, 'HKLM\\Software\\mthjk|%DATA%\\1234567890'
        )
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_regkey_value_observable_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_regkey_value_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, registry_key = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        registry_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
        self.assertEqual(attribute.type, 'regkey|value')
        self._assert_multiple_equal(
            attribute.uuid, registry_key.id.split('--')[1],
            registry_ref.split('--')[1]
        )
        self.assertEqual(
            attribute.value,
            f"{registry_key.key}|{registry_key['values'][0].data}"
        )
        self.assertFalse(attribute.to_ids)

    def test_stix21_bundle_with_size_in_bytes_indicator_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_size_in_bytes_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'size-in-bytes')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_url_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_url_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *stix_objects = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        grouped_objects = [stix_objects[i:i+4] for i in range(0, len(stix_objects), 4)]
        for attribute, objects in zip(attributes, grouped_objects):
            observed_data, observable, indicator, relationship = objects
            object_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
            self._assert_multiple_equal(
                attribute.uuid, object_ref.split('--')[1],
                observable.id.split('--')[1], indicator.id.split('--')[1]
            )
            self.assertEqual(attribute.value, observable.value)
            self.assertTrue(attribute.to_ids)
            if attribute.type == 'link':
                continue
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()),
                observed_data=[observed_data, observable, indicator, relationship]
            )

    def test_stix21_bundle_with_url_indicator_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_url_indicator_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *indicators = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        for attribute, indicator in zip(attributes, indicators):
            pattern = self._check_indicator_attribute(attribute, indicator)[1:-1]
            self.assertEqual(attribute.value, self._get_pattern_value(pattern))
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_url_observable_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_url_observable_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *observables = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        for attribute, observed_data, observable in zip(attributes, observables[::2], observables[1::2]):
            object_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
            self._assert_multiple_equal(
                attribute.uuid, object_ref.split('--')[1],
                observable.id.split('--')[1]
            )
            self.assertEqual(attribute.value, observable.value)
            self.assertFalse(attribute.to_ids)
            if attribute.type != 'link':
                continue
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()),
                observed_data=[observed_data, observable]
            )

    def test_stix21_bundle_with_vulnerability_attribute(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_vulnerability_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, vulnerability = bundle.objects
        attribute = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_vulnerability_attribute(attribute, vulnerability)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), stix=vulnerability
        )

    def test_stix21_bundle_with_x509_fingerprint_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_x509_fingerprint_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *stix_objects = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        grouped_objects = [stix_objects[i:i+4] for i in range(0, len(stix_objects), 4)]
        for attribute, objects in zip(attributes, grouped_objects):
            observed_data, observable, indicator, relationship = objects
            object_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
            self._assert_multiple_equal(
                attribute.uuid, object_ref.split('--')[1],
                observable.id.split('--')[1], indicator.id.split('--')[1]
            )
            hash_type = self.hash_types_mapping(attribute.type.split('-')[-1])
            self.assertEqual(attribute.value, observable.hashes[hash_type])
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()),
                observed_data=[observed_data, observable, indicator, relationship]
            )

    def test_stix21_bundle_with_x509_fingerprint_indicator_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_x509_fingerprint_indicator_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *indicators = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        for attribute, indicator in zip(attributes, indicators):
            pattern = self._check_indicator_attribute(attribute, indicator)
            identifier, value = pattern[1:-1].split(' = ')
            hash_type = self.hash_types_mapping(identifier.split('.')[-1].strip("'"))
            self.assertEqual(attribute.type, f'x509-fingerprint-{hash_type}')
            self.assertEqual(attribute.value, value.strip("'"))
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_x509_fingerprint_observable_attributes(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_x509_fingerprint_observable_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *observables = bundle.objects
        attributes = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(attributes), 3)
        for attribute, observed_data, observable in zip(attributes, observables[::2], observables[1::2]):
            object_ref = self._check_observed_data_attribute(attribute, observed_data)[0]
            self._assert_multiple_equal(
                attribute.uuid, object_ref.split('--')[1],
                observable.id.split('--')[1]
            )
            hash_type = self.hash_types_mapping(attribute.type.split('-')[-1])
            self.assertEqual(attribute.value, observable.hashes[hash_type])
            self.assertFalse(attribute.to_ids)

    ############################################################################
    #                         MISP EVENTS IMPORT TESTS                         #
    ############################################################################

    def _check_bundle_with_analyst_data(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, attr_indicator, attr_opinion, _, _, ip_address,
         attr_note, obj_indicator, obj_opinion, obj_note, report_note,
         report_opinion, grouping_note) = self._bundle_objects(bundle)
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
        event_report = event.event_reports[0]
        self.assertEqual(event_report.uuid, report_note.id.split('--')[1])
        self.assertEqual(event_report.content, report_note.content)
        self.assertEqual(event_report.name, report_note.abstract)
        self._check_misp_opinion(event_report.opinions[0], report_opinion)
        self._check_misp_note(event.notes[0], grouping_note)

    def test_stix21_bundle_with_analyst_data(self):
        self._check_bundle_with_analyst_data(
            TestInternalSTIX21Bundles.get_bundle_with_analyst_data()
        )

    def test_stix21_bundle_with_analyst_data_extension_syntax(self):
        self._check_bundle_with_analyst_data(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_analyst_data()
        )

    def _check_bundle_with_analyst_note_and_opinion_sharing_a_uuid(self, bundle):
        # MISP keeps notes and opinions in tables of their own, so an Analyst
        # Note and an Analyst Opinion sharing a uuid part cost nothing: both
        # keep it, and nothing is a collision to report.
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        *_, opinion, _, _, _, note = self._bundle_objects(bundle)
        attribute1, attribute2 = event.attributes
        self._check_misp_opinion(attribute1.opinions[0], opinion)
        self._check_misp_note(attribute2.notes[0], note)
        self.assertEqual(attribute1.opinions[0].uuid, attribute2.notes[0].uuid)
        self._check_uuid_collision_warning_absence(self.parser.warnings)

    def test_stix21_bundle_with_analyst_note_and_opinion_sharing_a_uuid(self):
        self._check_bundle_with_analyst_note_and_opinion_sharing_a_uuid(
            TestInternalSTIX21Bundles.get_bundle_with_analyst_note_and_opinion_sharing_a_uuid()
        )

    def test_stix21_bundle_with_analyst_note_and_opinion_sharing_a_uuid_extension_syntax(self):
        self._check_bundle_with_analyst_note_and_opinion_sharing_a_uuid(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_analyst_note_and_opinion_sharing_a_uuid()
        )

    def _check_bundle_with_sighting_opinion_and_analyst_note_sharing_a_uuid(self, bundle):
        # The Opinion MISP writes a sighting as merges into its attribute
        # without a uuid of its own, so sharing a uuid part with an Analyst
        # Note leaves the note the only record claiming it: nothing to report.
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        note = self._bundle_objects(bundle)[3]
        attribute = event.attributes[0]
        self.assertEqual(len(attribute.sightings), 1)
        self.assertEqual(attribute.sightings[0].type, '1')
        self._check_misp_note(attribute.notes[0], note)
        self._check_uuid_collision_warning_absence(self.parser.warnings)

    def test_stix21_bundle_with_sighting_opinion_and_analyst_note_sharing_a_uuid(self):
        self._check_bundle_with_sighting_opinion_and_analyst_note_sharing_a_uuid(
            TestInternalSTIX21Bundles.get_bundle_with_sighting_opinion_and_analyst_note_sharing_a_uuid()
        )

    def test_stix21_bundle_with_sighting_opinion_and_analyst_note_sharing_a_uuid_extension_syntax(self):
        self._check_bundle_with_sighting_opinion_and_analyst_note_sharing_a_uuid(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_sighting_opinion_and_analyst_note_sharing_a_uuid()
        )

    def test_stix21_bundle_with_colliding_analyst_note_uuids(self):
        # An Analyst Note and the 2.0 custom Analyst Note reaching the Bundle
        # as a dict both keep the uuid part of their id, so 2 notes carry one
        # uuid: both stay, the collision is reported.
        bundle = TestInternalSTIX21Bundles.get_bundle_with_colliding_analyst_note_uuids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        *_, note, custom_note = bundle.objects
        record_uuid = note['id'].split('--')[1]
        notes = [
            misp_note for attribute in event.attributes
            for misp_note in attribute.notes
        ]
        self.assertEqual(len(notes), 2)
        for misp_note in notes:
            self.assertEqual(misp_note.uuid, record_uuid)
        self._check_uuid_collision_warning(
            record_uuid, (note['id'], custom_note['id']), self.parser.warnings
        )

    def _check_bundle_with_colliding_analyst_opinion_uuids(self, bundle):
        # The same collision through the opinion path: an Analyst Opinion and
        # the 2.0 custom Analyst Opinion sharing a uuid part.
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        *_, opinion, _, custom_opinion = bundle.objects
        record_uuid = opinion['id'].split('--')[1]
        opinions = [
            misp_opinion for attribute in event.attributes
            for misp_opinion in attribute.opinions
        ]
        self.assertEqual(len(opinions), 2)
        for misp_opinion in opinions:
            self.assertEqual(misp_opinion.uuid, record_uuid)
        self._check_uuid_collision_warning(
            record_uuid, (opinion['id'], custom_opinion['id']),
            self.parser.warnings
        )

    def test_stix21_bundle_with_colliding_analyst_opinion_uuids(self):
        self._check_bundle_with_colliding_analyst_opinion_uuids(
            TestInternalSTIX21Bundles.get_bundle_with_colliding_analyst_opinion_uuids()
        )

    def test_stix21_bundle_with_colliding_analyst_opinion_uuids_extension_syntax(self):
        self._check_bundle_with_colliding_analyst_opinion_uuids(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_colliding_analyst_opinion_uuids()
        )

    def _check_bundle_with_custom_labels(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator, observed_data, domain, address = self._bundle_objects(bundle)
        misp_object, attribute = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        self.assertEqual(misp_object.timestamp, indicator.modified)
        name_label, category_label, free_tag = indicator.labels
        self.assertEqual(name_label, f'misp:name="{misp_object.name}"')
        self.assertEqual(
            category_label,
            f'misp:meta-category="{getattr(misp_object, "meta-category")}"'
        )
        domain_p, hostname_p, ip_p, port_p = indicator.pattern[1:-1].split(' AND ')
        domain_a, hostname_a, ip_a, port_a = misp_object.attributes
        self.assertEqual(domain_a.type, 'domain')
        self.assertEqual(domain_a.object_relation, 'domain')
        self.assertEqual(domain_a.value, self._get_pattern_value(domain_p))
        self.assertEqual(domain_a.tags[0].name, free_tag)
        self.assertEqual(hostname_a.type, 'hostname')
        self.assertEqual(hostname_a.object_relation, 'hostname')
        self.assertEqual(hostname_a.value, self._get_pattern_value(hostname_p))
        self.assertEqual(hostname_a.tags[0].name, free_tag)
        self.assertEqual(ip_a.type, 'ip-dst')
        self.assertEqual(ip_a.object_relation, 'ip')
        self.assertEqual(ip_a.value, self._get_pattern_value(ip_p))
        self.assertEqual(ip_a.tags[0].name, free_tag)
        self.assertEqual(port_a.type, 'port')
        self.assertEqual(port_a.object_relation, 'port')
        self.assertEqual(port_a.value, self._get_pattern_value(port_p))
        self.assertEqual(port_a.tags[0].name, free_tag)
        self.assertEqual(attribute.uuid, observed_data.id.split('--')[1])
        self._assert_multiple_equal(
            attribute.timestamp, observed_data.created, observed_data.modified
        )
        type_label, category_label, free_tag = observed_data.labels
        self.assertEqual(type_label, f'misp:type="{attribute.type}"')
        self.assertEqual(category_label, f'misp:category="{attribute.category}"')
        domain_ref, address_ref = observed_data.object_refs
        self._assert_multiple_equal(
            attribute.uuid, domain.id.split('--')[1], domain_ref.split('--')[1],
            address.id.split('--')[1], address_ref.split('--')[1]
        )
        self.assertEqual(attribute.type, 'domain|ip')
        self.assertEqual(attribute.value, f'{domain.value}|{address.value}')
        self.assertEqual(attribute.tags[0].name, free_tag)

    def test_stix21_bundle_with_custom_labels(self):
        self._check_bundle_with_custom_labels(
            TestInternalSTIX21Bundles.get_bundle_with_custom_labels()
        )

    def test_stix21_bundle_with_custom_labels_extension_syntax(self):
        self._check_bundle_with_custom_labels(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_custom_labels()
        )

    def test_stix21_bundle_with_dict_form_objects(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_dict_form_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator, note, opinion = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(self.parser.errors, {})
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertIsInstance(note, dict)
        misp_note = attribute.notes[0]
        self.assertEqual(misp_note.uuid, note['id'].split('--')[1])
        self.assertEqual(misp_note.note, note['x_misp_note'])
        self.assertEqual(misp_note.authors, note['x_misp_author'])
        self.assertEqual(misp_note.language, note['x_misp_language'])
        self.assertIsInstance(opinion, dict)
        misp_opinion = attribute.opinions[0]
        self.assertEqual(misp_opinion.uuid, opinion['id'].split('--')[1])
        self.assertEqual(misp_opinion.opinion, opinion['x_misp_opinion'])
        self.assertEqual(misp_opinion.comment, opinion['x_misp_comment'])
        self.assertEqual(misp_opinion.authors, opinion['x_misp_author'])
        for analyst_data, stix_object in (
                (misp_note, note), (misp_opinion, opinion)):
            for field in ('created', 'modified'):
                self.assertEqual(
                    getattr(analyst_data, field),
                    self._dict_form_timestamp(stix_object[field])
                )

    def test_stix21_bundle_with_duplicate_object_ids(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_duplicate_object_ids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, shadowed, indicator = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        # Last occurrence wins: the first Indicator sharing the id is gone.
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.value, 'circl.lu')
        self._check_duplicate_object_id_warning(
            shadowed.id, self.parser.warnings
        )

    def test_stix21_bundle_with_event_report(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_event_report()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, attack_pattern, ip_indicator, observed_data,
         _, _, domain_indicator, note_object, *_) = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        ip_address, attachment = event.attributes
        self.assertEqual(ip_address.uuid, ip_indicator.id.split('--')[1])
        self.assertEqual(
            attack_pattern.id.split('--')[1],
            ip_address.galaxies[0].clusters[0].uuid
        )
        self.assertEqual(attachment.uuid, observed_data.id.split('--')[1])
        domain_ip = event.objects[0]
        self.assertEqual(domain_ip.uuid, domain_indicator.id.split('--')[1])
        event_report = event.event_reports[0]
        self.assertEqual(event_report.uuid, note_object.id.split('--')[1])
        self.assertEqual(event_report.timestamp, note_object.modified)
        self.assertEqual(event_report.content, note_object.content)
        self.assertEqual(event_report.name, note_object.abstract)

    def _check_bundle_with_invalid_uuids(self, bundle):
        stix_objects = self._bundle_objects(bundle)
        grouping, ap1, coa1, indicator1 = stix_objects[1:5]
        ap2, od, _, ip_addr, custom, coa2, indicator2, vuln = stix_objects[8:16]
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        grouping_uuid = self._extract_uuid(grouping.id)
        self.assertEqual(
            self.parser.misp_event.uuid, uuid5(UUIDv4, grouping_uuid)
        )
        self.assertIn(
            f'Original UUID was: {grouping_uuid}',
            self.parser.misp_event.comment
        )
        attribute = self.parser.misp_event.attributes[0]
        indicator1_uuid = self._extract_uuid(indicator1.id)
        self.assertEqual(attribute.uuid, uuid5(UUIDv4, indicator1_uuid))
        self.assertIn(f'Original UUID was: {indicator1_uuid}', attribute.comment)
        tag_names = {tag.name for tag in attribute.tags}
        for stix_object in (ap1, coa1):
            self.assertTrue(
                any(stix_object.name in name for name in tag_names),
                f'{stix_object.name!r} not found in any tag: {tag_names}'
            )
        ap, ip_port1, btc, coa, ip_port2, vulnerability = self.parser.misp_event.objects
        ap_uuid = self._extract_uuid(ap2.id)
        self.assertEqual(ap.uuid, uuid5(UUIDv4, ap_uuid))
        self.assertIn(f'Original UUID was: {ap_uuid}', ap.comment)
        ip_port1_uuid = self._extract_uuid(od.id)
        self.assertEqual(ip_port1.uuid, uuid5(UUIDv4, ip_port1_uuid))
        self.assertIn(f'Original UUID was: {ip_port1_uuid}', ip_port1.comment)
        ip_dst = ip_port1.attributes[0]
        ip_dst_uuid = self._extract_uuid(ip_addr.id)
        self.assertEqual(ip_dst.uuid, uuid5(UUIDv4, ip_dst_uuid))
        self.assertIn(f'Original UUID was: {ip_dst_uuid}', ip_dst.comment)
        btc_uuid = self._extract_uuid(custom['id'])
        self.assertEqual(btc.uuid, uuid5(UUIDv4, btc_uuid))
        self.assertIn(f'Original UUID was: {btc_uuid}', btc.comment)
        custom_attributes = self._misp_type_value(custom, 'x_misp_attributes')
        self.assertEqual(len(btc.attributes), len(custom_attributes))
        for misp_attribute, custom_attribute in zip(btc.attributes, custom_attributes):
            attribute_uuid = custom_attribute['uuid']
            self.assertEqual(misp_attribute.uuid, uuid5(UUIDv4, attribute_uuid))
            self.assertIn(
                f'Original UUID was: {attribute_uuid}',
                misp_attribute.comment
            )
        coa_uuid = self._extract_uuid(coa2.id)
        self.assertEqual(
            coa.uuid,
            uuid5(UUIDv4, coa_uuid),
            ip_port2.references[0].referenced_uuid
        )
        self.assertIn(f'Original UUID was: {coa_uuid}', coa.comment)
        indicator2_uuid = self._extract_uuid(indicator2.id)
        self._assert_multiple_equal(
            ip_port2.uuid,
            uuid5(UUIDv4, indicator2_uuid),
            ap.references[0].referenced_uuid,
            ip_port1.references[0].referenced_uuid,
            btc.references[0].referenced_uuid,
            vulnerability.references[0].referenced_uuid
        )
        self.assertIn(f'Original UUID was: {indicator2_uuid}', ip_port2.comment)
        vulnerability_uuid = self._extract_uuid(vuln.id)
        self.assertEqual(
            vulnerability.uuid,
            uuid5(UUIDv4, vulnerability_uuid),
            coa.references[0].referenced_uuid
        )
        self.assertIn(f'Original UUID was: {vulnerability_uuid}', vulnerability.comment)

    def test_stix21_bundle_with_invalid_uuids(self):
        self._check_bundle_with_invalid_uuids(
            TestInternalSTIX21Bundles.get_bundle_with_invalid_uuids()
        )

    def test_stix21_bundle_with_invalid_uuids_extension_syntax(self):
        self._check_bundle_with_invalid_uuids(
            TestInternalSTIX21Bundles.get_bundle_with_invalid_uuids_extension_syntax()
        )

    def _check_lone_indicator_nested_room_value(
            self, case, name, companion, attribute):
        # The MISP value a lone Indicator compares in a Nested Room of the
        # MISP property extension goes to the MISP object the room's part
        # converts to: the one holding `companion`
        bundle = getattr(
            TestInternalSTIX21Bundles,
            f'get_extension_syntax_bundle_with_lone_indicator_{case}'
        )()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(dict(self.parser.errors), {})
        misp_object, = (
            misp_object for misp_object in self.parser.misp_event.objects
            if misp_object.name == name and companion in {
                (attribute.object_relation, attribute.value)
                for attribute in misp_object.attributes
            }
        )
        self.assertIn(
            ('text', *attribute, True),
            [
                (attribute.type, attribute.object_relation, attribute.value,
                 attribute.to_ids)
                for attribute in misp_object.attributes
            ]
        )

    def test_stix21_bundle_with_lone_indicator_pe_section_nested_room(self):
        self._check_lone_indicator_nested_room_value(
            'pe_section_nested_room', 'pe-section', ('name', '.rsrc'),
            ('text', 'Section text')
        )

    def test_stix21_bundle_with_lone_indicator_second_registry_value_nested_room(self):
        # The Nested Room of the second value of a key goes to the second
        # registry value, not to the first one
        self._check_lone_indicator_nested_room_value(
            'second_registry_value_nested_room', 'registry-key-value',
            ('name', 'Bar'), ('data', 'Other data')
        )

    def test_stix21_bundle_with_lone_indicator_single_registry_value_nested_room(self):
        # A key holding a single value converts to one registry-key object,
        # which holds the value's MISP values as it holds its other values,
        # and the message about one names that object
        self._check_lone_indicator_nested_room_value(
            'single_registry_value_nested_room', 'registry-key',
            ('name', 'RegistryName'), ('xy', 'Other data')
        )
        self._check_unknown_custom_property_warning(
            'registry-key',
            f"extensions.'{MISP_PROPERTY_EXTENSION_ID}'.values.'0'.misp_xy",
            'xy', self.parser.warnings
        )

    def test_stix21_bundle_with_lone_indicator_standalone_registry_value_nested_room(self):
        self._check_lone_indicator_nested_room_value(
            'standalone_registry_value_nested_room', 'registry-key-value',
            ('name', 'RegistryName'), ('data', 'Other data')
        )

    def test_stix21_bundle_with_lone_indicator_other_extension_path(self):
        # A path into another extension definition is one no reader knows,
        # where a Nested Room would sit included: each Indicator is lost with
        # the per-object error, as for any comparison its reader does not know
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_lone_indicator_other_extension_path()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(self.parser.misp_event.objects, [])
        errors = self._reported_messages(self.parser.errors)
        self.assertEqual(len(errors), 2)
        for indicator_id in ('indicator--b0f55591-6a63-4fbd-a169-064e64738d95',
                             'indicator--8b5e3f2a-1c4d-4e6f-9a7b-2c3d4e5f6a7b'):
            self.assertEqual(
                len(
                    [
                        error for error in errors
                        if 'Error while parsing the Indicator object with id '
                        f'{indicator_id}' in error
                    ]
                ),
                1, indicator_id
            )

    def test_stix21_bundle_with_lone_indicator_unknown_extension_properties(self):
        # A name no template nor table knows keeps its value as a text
        # attribute, and the message names the value where and as the
        # pattern compares it: at the top level of the extension, and in each
        # kind of Nested Room
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_lone_indicator_unknown_extension_properties()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(
            sorted(
                (misp_object.name, attribute.type, attribute.value)
                for misp_object in self.parser.misp_event.objects
                for attribute in misp_object.attributes
                if attribute.object_relation == 'xy'
            ),
            [
                ('mutex', 'text', 'mutex value'), ('pe', 'text', 'pe value'),
                ('pe-section', 'text', 'section value'),
                ('registry-key-value', 'text', 'registry value')
            ]
        )
        warnings = self._reports_matching(
            self.parser.warnings, 'Unknown custom property'
        )
        self.assertEqual(len(warnings), 4)
        for nested_room in ('', 'windows_pebinary_ext.',
                            "windows_pebinary_ext.sections.'0'.", "values.'1'."):
            path = (
                f"extensions.'{MISP_PROPERTY_EXTENSION_ID}'.{nested_room}misp_xy"
            )
            self.assertEqual(
                len([warning for warning in warnings if f'"{path}"' in warning]),
                1, path
            )
        self.assertNotIn('x_misp_xy', '\n'.join(warnings))

    def test_stix21_bundle_with_merged_indicator_on_different_values(self):
        # The Observed Data wins the merge, as it does for the content this
        # was built for, but what only the Indicator carried is now named.
        bundle = TestInternalSTIX21Bundles.get_bundle_with_merged_indicator_on_different_values()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, _, indicator, _ = bundle.objects
        attribute = self._check_misp_event_features(event, grouping)[0]
        record_uuid = indicator.id.split('--')[1]
        self.assertEqual(len(event.attributes), 1)
        self.assertEqual(attribute.uuid, record_uuid)
        self.assertEqual(attribute.value, 'circl.lu')
        self._check_merged_indicator_warning(
            record_uuid, (indicator.id, observed_data.id),
            ('misp-project.org',), self.parser.warnings
        )

    def test_stix21_bundle_with_merged_indicator_on_matching_values(self):
        # The 2 renderings a MISP record exports say the same thing, so the
        # merge restoring that record takes nothing away.
        bundle = TestInternalSTIX21Bundles.get_bundle_with_domain_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self.assertEqual(len(event.attributes), 1)
        self.assertEqual(event.attributes[0].value, 'circl.lu')
        self._check_merged_indicator_warning_absence(self.parser.warnings)

    def test_stix21_bundle_with_merged_indicator_on_extension_paths(self):
        # The pattern of a Merged Indicator is read by value only: what it
        # compares through MISP Extension paths, a list item under `[*]` or a
        # value with its data, takes `to_ids` and is no loss to report.
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_merged_indicator_on_extension_paths()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(
            {
                (attribute.object_relation, attribute.value): attribute.to_ids
                for attribute in self.parser.misp_event.objects[0].attributes
            },
            {
                ('account-id', '1392781243'): False,
                ('account-name', 'octocat'): False,
                ('link', 'https://facebook.com/octocat'): False,
                ('link', 'https://facebook.com/octocat.tv'): True,
                ('user-avatar', 'octocat.png'): True
            }
        )
        self._check_merged_indicator_warning_absence(self.parser.warnings)

    def test_stix21_bundle_with_merged_indicator_out_of_the_artifacts(self):
        # The values read from an artifact, its file name and url included,
        # take `to_ids` from the Merged Indicator's pattern as every other
        # value does: none here, as it compares nothing the observables carry
        from misp_stix_converter import InternalSTIX2toMISPParser
        from stix2.parsing import dict_to_stix2
        for case in ('file', 'image', 'lnk'):
            for syntax in ('bundle', 'extension_syntax_bundle'):
                with self.subTest(case=case, syntax=syntax):
                    getter = f'get_{syntax}_with_{case}_observable_object'
                    bundle = json.loads(
                        getattr(TestInternalSTIX21Bundles, getter)().serialize()
                    )
                    for stix_object in bundle['objects']:
                        if stix_object['type'] == 'indicator':
                            stix_object['pattern'] = "[file:name = 'none.exe']"
                    parser = InternalSTIX2toMISPParser()
                    parser.load_stix_bundle(
                        dict_to_stix2(bundle, allow_custom=True)
                    )
                    parser.parse_stix_bundle()
                    self.assertEqual(
                        [
                            attribute.object_relation
                            for misp_object in parser.misp_event.objects
                            for attribute in misp_object.attributes
                            if attribute.to_ids
                        ],
                        []
                    )

    def test_stix21_bundle_with_merged_indicator_on_narrowed_value(self):
        # A value the Observed Data narrows is a value the merge takes away,
        # so the comparison cannot settle for the pattern being contained.
        bundle = TestInternalSTIX21Bundles.get_bundle_with_merged_indicator_on_narrowed_value()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, _, observed_data, _, indicator, _ = bundle.objects
        self.assertEqual(len(event.attributes), 1)
        self.assertEqual(event.attributes[0].value, 'www.circl.lu')
        self._check_merged_indicator_warning(
            indicator.id.split('--')[1], (indicator.id, observed_data.id),
            ('circl.lu',), self.parser.warnings
        )

    def test_stix21_bundle_with_merged_indicator_without_stix_pattern(self):
        # No comparison to run: the whole rule goes with the merge.
        bundle = TestInternalSTIX21Bundles.get_bundle_with_merged_indicator_without_stix_pattern()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, _, observed_data, _, indicator, _ = bundle.objects
        self.assertEqual(len(event.attributes), 1)
        self.assertEqual(event.attributes[0].value, 'circl.lu')
        self._check_merged_indicator_warning(
            indicator.id.split('--')[1], (indicator.id, observed_data.id),
            (indicator.pattern,), self.parser.warnings
        )

    def _check_bundle_with_multiple_reports_as_multiple_events(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        (_, grouping1, od1, _, od2, _, indicator1, _, grouping2, indicator2,
         indicator3, malware, relation1, relation2) = self._bundle_objects(bundle)
        self._check_events_from_bundle_with_multiple_reports(
            grouping1, od1, od2, indicator1, grouping2, indicator2,
            indicator3, malware, relation1, relation2
        )

    def test_stix21_bundle_with_multiple_reports_as_multiple_events(self):
        self._check_bundle_with_multiple_reports_as_multiple_events(
            TestInternalSTIX21Bundles.get_bundle_with_multiple_reports()
        )

    def test_stix21_bundle_with_multiple_reports_as_multiple_events_extension_syntax(self):
        self._check_bundle_with_multiple_reports_as_multiple_events(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_multiple_reports()
        )

    def _check_bundle_with_multiple_reports_as_single_event(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(single_event = True)
        (_, _, od1, _, od2, _, indicator1, _, _, indicator2, indicator3,
         malware, relation1, relation2) = self._bundle_objects(bundle)
        self._check_single_event_from_bundle_with_multiple_reports(
            (od1, od2, indicator1, indicator2, indicator3, malware, relation1, relation2),
            bundle.id
        )

    def test_stix21_bundle_with_multiple_reports_as_single_event(self):
        self._check_bundle_with_multiple_reports_as_single_event(
            TestInternalSTIX21Bundles.get_bundle_with_multiple_reports()
        )

    def test_stix21_bundle_with_multiple_reports_as_single_event_extension_syntax(self):
        self._check_bundle_with_multiple_reports_as_single_event(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_multiple_reports()
        )

    def _check_bundle_with_no_report(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        _, od1, _, indicator1, _, od2, _, indicator2, indicator3, malware, relation1, relation2 = self._bundle_objects(bundle)
        self._check_event_from_bundle_with_no_report(
            (od1, indicator1, od2, indicator2, indicator3, malware, relation1, relation2),
            bundle.id
        )

    def test_stix21_bundle_with_no_report(self):
        self._check_bundle_with_no_report(
            TestInternalSTIX21Bundles.get_bundle_with_no_report()
        )

    def test_stix21_bundle_with_no_report_extension_syntax(self):
        self._check_bundle_with_no_report(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_no_report()
        )

    def _check_bundle_with_sightings(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *stix_objects, identity1, identity2, identity3, identity4 = self._bundle_objects(bundle)
        identities = (identity1, identity2, identity3, identity4)
        self.assertEqual(event.uuid, grouping.id.split('--')[1])
        self.assertEqual(len(event.attributes), 2)
        AS, domain  = event.attributes
        observed_data, _, sighting1, sighting2, opinion1, opinion2, indicator, sighting3, opinion3, sighting4, opinion4 = stix_objects
        self.assertEqual(AS.uuid, observed_data.id.split('--')[1])
        self.assertEqual(len(AS.sightings), 4)
        stix_objects = (sighting1, sighting2, opinion1, opinion2)
        for sighting, stix_object, identity in zip(AS.sightings, stix_objects, identities):
            self.assertEqual(sighting.date_sighting, self._timestamp_from_datetime(stix_object.modified))
            self.assertEqual(sighting.type, '0' if stix_object.type == 'sighting' else '1')
            self.assertEqual(sighting.Organisation['uuid'], identity.id.split('--')[1])
            self.assertEqual(sighting.Organisation['name'], identity.name)
        self.assertEqual(domain.uuid, indicator.id.split('--')[1])
        self.assertEqual(len(domain.sightings), 4)
        stix_objects = (sighting3, sighting4, opinion3, opinion4)
        identities = (identity1, identity3, identity2, identity4)
        for sighting, stix_object, identity in zip(domain.sightings, stix_objects, identities):
            self.assertEqual(sighting.date_sighting, self._timestamp_from_datetime(stix_object.modified))
            self.assertEqual(sighting.type, '0' if stix_object.type == 'sighting' else '1')
            self.assertEqual(sighting.Organisation['uuid'], identity.id.split('--')[1])
            self.assertEqual(sighting.Organisation['name'], identity.name)
        # `sighting_of_ref` lookups resolve references - never MISP records
        # claiming a uuid - so nothing here is a collision to report.
        self._check_uuid_collision_warning_absence(self.parser.warnings)

    def test_stix21_bundle_with_sightings(self):
        self._check_bundle_with_sightings(
            TestInternalSTIX21Bundles.get_bundle_with_sightings()
        )

    def test_stix21_bundle_with_sightings_extension_syntax(self):
        self._check_bundle_with_sightings(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_sightings()
        )

    def _check_bundle_with_sightings_missing_identities(self, bundle):
        # The sightings are parsed once every object is: a sighting whose
        # organisation the bundle does not carry costs at most itself, never
        # the rest of the document
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *stix_objects, identity1, identity2, identity4 = self._bundle_objects(bundle)
        self.assertEqual(event.uuid, grouping.id.split('--')[1])
        self.assertEqual(len(event.attributes), 2)
        AS, domain = event.attributes
        observed_data, _, sighting1, sighting2, opinion1, opinion2, indicator, sighting3, opinion3, sighting4, opinion4 = stix_objects
        absent_id = 'identity--93d5d857-822c-4c53-ae81-a05ffcbd2a90'
        self.assertEqual(AS.uuid, observed_data.id.split('--')[1])
        self.assertEqual(len(AS.sightings), 4)
        stix_objects = (sighting1, sighting2, opinion1, opinion2)
        for sighting, stix_object in zip(AS.sightings, stix_objects):
            self.assertEqual(sighting.date_sighting, self._timestamp_from_datetime(stix_object.modified))
            self.assertEqual(sighting.type, '0' if stix_object.type == 'sighting' else '1')
        no_organisation, *sightings = AS.sightings
        # MISP writes a sighting with no Organisation with no where_sighted_refs
        self.assertNotIn('Organisation', no_organisation.to_dict())
        # The Opinion keeps the organisation its author reference and the
        # first of its authors name, with a warning
        organisations = (
            (identity2.id, identity2.name),
            (absent_id, 'Oscorp Industries'),
            (identity4.id, identity4.name)
        )
        for sighting, (identity_id, name) in zip(sightings, organisations):
            self.assertEqual(sighting.Organisation['uuid'], identity_id.split('--')[1])
            self.assertEqual(sighting.Organisation['name'], name)
        self._check_absent_identity_report(self.parser.warnings, opinion1.id, absent_id)
        self.assertEqual(self._reports_matching(self.parser.errors, opinion1.id), [])
        # The Sighting, and the Opinion with no authors, have no organisation
        # to give: each is dropped, with an error
        self.assertEqual(domain.uuid, indicator.id.split('--')[1])
        self.assertEqual(len(domain.sightings), 2)
        stix_objects = (sighting3, opinion3)
        identities = (identity1, identity2)
        for sighting, stix_object, identity in zip(domain.sightings, stix_objects, identities):
            self.assertEqual(sighting.date_sighting, self._timestamp_from_datetime(stix_object.modified))
            self.assertEqual(sighting.type, '0' if stix_object.type == 'sighting' else '1')
            self.assertEqual(sighting.Organisation['uuid'], identity.id.split('--')[1])
            self.assertEqual(sighting.Organisation['name'], identity.name)
        for stix_object in (sighting4, opinion4):
            self._check_absent_identity_report(self.parser.errors, stix_object.id, absent_id)

    def test_stix21_bundle_with_sightings_missing_identities(self):
        self._check_bundle_with_sightings_missing_identities(
            TestInternalSTIX21Bundles.get_bundle_with_sightings_missing_identities()
        )

    def test_stix21_bundle_with_sightings_missing_identities_extension_syntax(self):
        self._check_bundle_with_sightings_missing_identities(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_sightings_missing_identities()
        )

    def test_stix21_bundle_with_sighting_opinion_author_ref_not_an_identifier(self):
        # Only the custom property syntax reaches the sightings with such a
        # reference: the MISP property extension refuses it as it loads
        bundle = TestInternalSTIX21Bundles.get_bundle_with_sighting_opinion_author_ref_not_an_identifier()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(len(self.parser.misp_event.attributes), 2)
        AS, domain = self.parser.misp_event.attributes
        _, _, _, _, sighting1, sighting2, opinion1, opinion2, *_ = self._bundle_objects(bundle)
        self.assertEqual(
            [sighting.date_sighting for sighting in AS.sightings],
            [
                self._timestamp_from_datetime(stix_object.modified)
                for stix_object in (sighting1, sighting2, opinion1)
            ]
        )
        self.assertEqual(len(domain.sightings), 4)
        self.assertEqual(len(self._reports_matching(self.parser.errors, opinion2.id)), 1)

    def _check_bundle_with_single_report(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        _, grouping, od1, _, indicator1, _, od2, _, indicator2, indicator3, malware, relation1, relation2 = self._bundle_objects(bundle)
        self._check_event_from_bundle_with_single_report(
            (grouping, od1, indicator1, od2, indicator2, indicator3, malware, relation1, relation2)
        )

    def test_stix21_bundle_with_single_report(self):
        self._check_bundle_with_single_report(
            TestInternalSTIX21Bundles.get_bundle_with_single_report()
        )

    def test_stix21_bundle_with_single_report_extension_syntax(self):
        self._check_bundle_with_single_report(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_single_report()
        )

    ############################################################################
    #                        MISP GALAXIES IMPORT TESTS                        #
    ############################################################################

    def _check_bundle_with_attack_pattern_galaxy(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, attack_pattern = self._bundle_objects(bundle)
        self._check_misp_event_features_from_grouping(event, grouping)
        galaxy = event.galaxies[0]
        self._check_attack_pattern_galaxy(galaxy, attack_pattern)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(
            f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names
        )
        if documented:
            self._populate_galaxy_documentation(
                galaxy=event.galaxies[0], attack_pattern=attack_pattern
            )

    def test_stix21_bundle_with_attack_pattern_galaxy(self):
        self._check_bundle_with_attack_pattern_galaxy(
            TestInternalSTIX21Bundles.get_bundle_with_attack_pattern_galaxy()
        )

    def test_stix21_bundle_with_attack_pattern_galaxy_extension_syntax(self):
        self._check_bundle_with_attack_pattern_galaxy(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_attack_pattern_galaxy(),
            documented=True
        )

    def test_stix21_bundle_with_course_of_action_galaxy(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_course_of_action_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, course_of_action = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        galaxy = event.galaxies[0]
        self._check_course_of_action_galaxy(galaxy, course_of_action)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)
        self._populate_galaxy_documentation(
            galaxy=event.galaxies[0], course_of_action=course_of_action
        )

    def _check_bundle_with_colliding_acs_marking_cluster_uuid(self, bundle):
        # An ACS marking's cluster carries the raw uuid part of the marking
        # id, so it collides with the cluster of a galaxy Malware sharing
        # that part. No 2.0 twin: STIX 2.0 markings carry no extensions.
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        _, _, malware, marking = self._bundle_objects(bundle)
        self._check_uuid_collision_warning(
            malware.id.split('--')[1], (malware.id, marking.id),
            self.parser.warnings
        )

    def test_stix21_bundle_with_colliding_acs_marking_cluster_uuid(self):
        self._check_bundle_with_colliding_acs_marking_cluster_uuid(
            TestInternalSTIX21Bundles.get_bundle_with_colliding_acs_marking_cluster_uuid()
        )

    def test_stix21_bundle_with_colliding_acs_marking_cluster_uuid_extension_syntax(self):
        self._check_bundle_with_colliding_acs_marking_cluster_uuid(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_colliding_acs_marking_cluster_uuid()
        )

    def _check_bundle_with_colliding_galaxy_cluster_uuids(self, bundle):
        # A cluster keeps only the part after `--` of the STIX id it comes
        # from, so 2 galaxy-mapped objects of different types sharing a uuid
        # part yield 2 clusters carrying one uuid: the collision is reported.
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, _, malware, threat_actor = self._bundle_objects(bundle)
        record_uuid = malware.id.split('--')[1]
        clusters = [
            cluster for galaxy in event.galaxies
            for cluster in galaxy.clusters
        ]
        self.assertEqual(len(clusters), 2)
        for cluster in clusters:
            self.assertEqual(cluster.uuid, record_uuid)
        self._check_uuid_collision_warning(
            record_uuid, (malware.id, threat_actor.id), self.parser.warnings
        )

    def test_stix21_bundle_with_colliding_galaxy_cluster_uuids(self):
        self._check_bundle_with_colliding_galaxy_cluster_uuids(
            TestInternalSTIX21Bundles.get_bundle_with_colliding_galaxy_cluster_uuids()
        )

    def test_stix21_bundle_with_colliding_galaxy_cluster_uuids_extension_syntax(self):
        self._check_bundle_with_colliding_galaxy_cluster_uuids(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_colliding_galaxy_cluster_uuids()
        )

    def _check_bundle_with_colliding_custom_galaxy_cluster_uuid(self, bundle):
        # The custom galaxy path assigns the cluster uuid the same way, so a
        # Custom Galaxy Cluster collides with a galaxy Malware sharing its
        # uuid part just as 2 galaxy-mapped objects do.
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, _, malware, custom = self._bundle_objects(bundle)
        record_uuid = malware.id.split('--')[1]
        clusters = [
            cluster for galaxy in event.galaxies
            for cluster in galaxy.clusters
        ]
        self.assertEqual(len(clusters), 2)
        for cluster in clusters:
            self.assertEqual(cluster.uuid, record_uuid)
        self._check_uuid_collision_warning(
            record_uuid, (malware.id, custom['id']), self.parser.warnings
        )

    def test_stix21_bundle_with_colliding_custom_galaxy_cluster_uuid(self):
        self._check_bundle_with_colliding_custom_galaxy_cluster_uuid(
            TestInternalSTIX21Bundles.get_bundle_with_colliding_custom_galaxy_cluster_uuid()
        )

    def test_stix21_bundle_with_colliding_custom_galaxy_cluster_uuid_extension_syntax(self):
        self._check_bundle_with_colliding_custom_galaxy_cluster_uuid(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_colliding_custom_galaxy_cluster_uuid()
        )

    def _check_bundle_with_custom_galaxy(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, custom = self._bundle_objects(bundle)
        self._check_misp_event_features_from_grouping(event, grouping)
        galaxy = event.galaxies[0]
        self._check_custom_galaxy(galaxy, custom)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)

    def test_stix21_bundle_with_custom_galaxy(self):
        self._check_bundle_with_custom_galaxy(
            TestInternalSTIX21Bundles.get_bundle_with_custom_galaxy()
        )

    def test_stix21_bundle_with_custom_galaxy_extension_syntax(self):
        self._check_bundle_with_custom_galaxy(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_custom_galaxy()
        )

    def _check_bundle_with_custom_galaxy_as_tags(self, bundle):
        # A cluster of a galaxy type STIX has no object for gives the event a
        # tag, as a mapped one does, and no galaxy
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(galaxies_as_tags=True)
        event = self.parser.misp_event
        self.assertEqual(event.galaxies, [])
        self.assertIn(
            'misp-galaxy:tea-matrix="Milk in tea"',
            {tag.name for tag in event.tags}
        )

    def test_stix21_bundle_with_custom_galaxy_as_tags(self):
        self._check_bundle_with_custom_galaxy_as_tags(
            TestInternalSTIX21Bundles.get_bundle_with_custom_galaxy()
        )

    def test_stix21_bundle_with_custom_galaxy_as_tags_extension_syntax(self):
        self._check_bundle_with_custom_galaxy_as_tags(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_custom_galaxy()
        )

    def _check_bundle_with_custom_galaxy_on_attribute_and_object_as_tags(
            self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(galaxies_as_tags=True)
        event = self.parser.misp_event
        [attribute] = event.attributes
        [misp_object] = event.objects
        for record in (attribute, *misp_object.attributes):
            self.assertIn(
                'misp-galaxy:tea-matrix="Milk in tea"',
                {tag.name for tag in record.tags}
            )
            self.assertEqual(record.galaxies, [])
        self.assertEqual(event.galaxies, [])

    def test_stix21_bundle_with_custom_galaxy_on_attribute_and_object_as_tags(self):
        self._check_bundle_with_custom_galaxy_on_attribute_and_object_as_tags(
            TestInternalSTIX21Bundles.get_bundle_with_custom_galaxy_on_attribute_and_object()
        )

    def test_stix21_bundle_with_custom_galaxy_on_attribute_and_object_as_tags_extension_syntax(self):
        self._check_bundle_with_custom_galaxy_on_attribute_and_object_as_tags(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_custom_galaxy_on_attribute_and_object()
        )

    def test_stix21_bundle_with_threat_actor_galaxy_carrying_its_tag_by_uuid(self):
        # A cluster an instance made is tagged by its uuid: its object
        # carries that tag, which names it where its value would not
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag(bundle, tag_name)

    def test_stix21_bundle_with_threat_actor_galaxy_carrying_its_tag_by_uuid_extension_syntax(self):
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag(bundle, tag_name)

    def test_stix21_bundle_with_custom_galaxy_carrying_its_tag_by_uuid(self):
        tag_name = 'misp-galaxy:tea-matrix="24430dc6-9c27-4b3c-a5e7-6dda478fffa0"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_custom_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag(bundle, tag_name)

    def test_stix21_bundle_with_custom_galaxy_carrying_its_tag_by_uuid_extension_syntax(self):
        tag_name = 'misp-galaxy:tea-matrix="24430dc6-9c27-4b3c-a5e7-6dda478fffa0"'
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_custom_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag(bundle, tag_name)

    def test_stix21_bundle_with_threat_actor_galaxy_carrying_its_tag_by_value(self):
        # A cluster MISP ships is tagged by its value: the carried tag is kept
        # on the cluster all the same, so the next export carries it again
        tag_name = 'misp-galaxy:threat-actor="Cutting Kitten"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag(bundle, tag_name)

    def test_stix21_bundle_with_custom_galaxy_carrying_its_tag_by_value(self):
        tag_name = 'misp-galaxy:tea-matrix="Milk in tea"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_custom_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag(bundle, tag_name)

    def test_stix21_bundle_with_threat_actor_galaxy_carrying_its_tag_by_value_extension_syntax(self):
        tag_name = 'misp-galaxy:threat-actor="Cutting Kitten"'
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag(bundle, tag_name)

    def test_stix21_bundle_with_custom_galaxy_carrying_its_tag_by_value_extension_syntax(self):
        tag_name = 'misp-galaxy:tea-matrix="Milk in tea"'
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_custom_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag(bundle, tag_name)

    def test_stix21_bundle_with_threat_actor_galaxy_carrying_no_tag(self):
        # No tag carried: the records are tagged by the cluster value, which
        # the cluster does not keep as its own tag
        self._check_cluster_tag(
            TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(),
            'misp-galaxy:threat-actor="Cutting Kitten"', kept=False
        )

    def test_stix21_bundle_with_custom_galaxy_carrying_no_tag(self):
        self._check_cluster_tag(
            TestInternalSTIX21Bundles.get_bundle_with_custom_galaxy_on_attribute_and_object(),
            'misp-galaxy:tea-matrix="Milk in tea"', kept=False
        )

    def test_stix21_bundle_with_galaxy_carrying_a_tag_value_a_tag_cannot_carry(self):
        # The carried value goes through the tag builder like any other: what
        # a tag cannot carry has the tag name the cluster by its uuid
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            f'misp-galaxy:threat-actor="{SMUGGLING_TAG_VALUE}"'
        )
        self._check_cluster_tag(bundle, tag_name)
        self._check_cluster_tag_by_uuid_warning(
            SMUGGLING_TAG_VALUE, '11e17436-6ede-4733-8547-4ce0254ea19e',
            self.parser.warnings
        )

    def test_stix21_bundle_with_threat_actor_galaxy_carrying_its_tag_by_uuid_as_tags(self):
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_as_tags(bundle, tag_name)

    def test_stix21_bundle_with_custom_galaxy_carrying_its_tag_by_uuid_as_tags(self):
        tag_name = 'misp-galaxy:tea-matrix="24430dc6-9c27-4b3c-a5e7-6dda478fffa0"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_custom_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_as_tags(bundle, tag_name)

    def test_stix21_bundle_with_galaxy_carrying_a_tag_value_a_tag_cannot_carry_as_tags(self):
        # No cluster to keep the tag in step with: the carried value is
        # cleaned, as a guessed one is
        bundle = TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            f'misp-galaxy:threat-actor="{SMUGGLING_TAG_VALUE}"'
        )
        self._check_cluster_tag_as_tags(
            bundle, f'misp-galaxy:threat-actor="{SANITISED_TAG_VALUE}"'
        )
        self._check_sanitised_tag_warning(
            SMUGGLING_TAG_VALUE, SANITISED_TAG_VALUE, self.parser.warnings
        )

    def test_stix21_bundle_with_tool_galaxy_carrying_its_tag_as_tags(self):
        # The tag of a cluster MISP ships names it by its value, which the
        # STIX name alone does not hold for a `mitre-*` type
        tag_name = 'misp-galaxy:mitre-tool="cmd - S0106"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_tool_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_as_tags(bundle, tag_name)

    def test_stix21_bundle_with_threat_actor_galaxy_carrying_its_tag_out_of_meta(self):
        # The carried tag is the cluster's own tag, not one of its meta labels
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        for cluster in self._check_cluster_tag(bundle, tag_name):
            self.assertNotIn('labels', cluster.meta)

    def test_stix21_bundle_with_malware_galaxy_carrying_its_tag_out_of_meta(self):
        tag_name = 'misp-galaxy:mitre-malware="b8eb28e4-48a6-40ae-951a-328714f75eda"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_malware_galaxy_on_attribute_and_object(
            tag_name
        )
        for cluster in self._check_cluster_tag(bundle, tag_name):
            self.assertNotIn('labels', cluster.meta)

    def test_stix21_bundle_with_tool_galaxy_carrying_its_tag_out_of_meta(self):
        tag_name = 'misp-galaxy:mitre-tool="bba595da-b73a-4354-aa6c-224d4de7cb4e"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_tool_galaxy_on_attribute_and_object(
            tag_name
        )
        for cluster in self._check_cluster_tag(bundle, tag_name):
            self.assertNotIn('labels', cluster.meta)

    def test_stix21_bundle_with_galaxy_carrying_a_tag_of_another_galaxy(self):
        # Only the label of the cluster's own galaxy type carries its tag:
        # another one is a meta label, as any other label is
        label = 'misp-galaxy:mitre-intrusion-set="APT16 - G0023"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            label
        )
        clusters = self._check_cluster_tag(
            bundle, 'misp-galaxy:threat-actor="Cutting Kitten"', kept=False
        )
        for cluster in clusters:
            self.assertEqual(cluster.meta['labels'], [label])

    def test_stix21_bundle_with_galaxy_carrying_a_tag_of_another_galaxy_as_tags(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            'misp-galaxy:mitre-intrusion-set="APT16 - G0023"'
        )
        self._check_cluster_tag_as_tags(
            bundle, 'misp-galaxy:threat-actor="Cutting Kitten"'
        )

    def test_stix21_bundle_with_galaxy_carrying_an_empty_tag(self):
        # An empty value slot carries no tag: the cluster value names the
        # cluster, as when no tag was carried, and nothing is reported. The
        # label is still that of the cluster's own galaxy, so no meta label.
        bundle = TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            'misp-galaxy:threat-actor=""'
        )
        clusters = self._check_cluster_tag(
            bundle, 'misp-galaxy:threat-actor="Cutting Kitten"', kept=False
        )
        for cluster in clusters:
            self.assertNotIn('labels', cluster.meta)
        self.assertEqual(dict(self.parser.warnings), {})

    def test_stix21_bundle_with_galaxy_carrying_an_empty_tag_as_tags(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            'misp-galaxy:threat-actor=""'
        )
        self._check_cluster_tag_as_tags(
            bundle, 'misp-galaxy:threat-actor="Cutting Kitten"'
        )
        self.assertEqual(dict(self.parser.warnings), {})

    def test_stix21_bundle_with_threat_actor_galaxy_on_the_event_too(self):
        # The Grouping lists the cluster, which says the event holds it only
        # while no record does: its label says it when a record does too
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_on_the_event_too(bundle, tag_name)

    def test_stix21_bundle_with_threat_actor_galaxy_on_the_event_too_extension_syntax(self):
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_on_the_event_too(bundle, tag_name)

    def test_stix21_bundle_with_custom_galaxy_on_the_event_too(self):
        tag_name = 'misp-galaxy:tea-matrix="24430dc6-9c27-4b3c-a5e7-6dda478fffa0"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_custom_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_on_the_event_too(bundle, tag_name)

    def test_stix21_bundle_with_custom_galaxy_on_the_event_too_extension_syntax(self):
        tag_name = 'misp-galaxy:tea-matrix="24430dc6-9c27-4b3c-a5e7-6dda478fffa0"'
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_custom_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_on_the_event_too(bundle, tag_name)

    def test_stix21_bundle_with_threat_actor_galaxy_carrying_no_tag_on_the_event_too(self):
        # No tag carried: the label names the cluster by its value, as the
        # tag built for the records does
        self._check_cluster_tag_on_the_event_too(
            TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(),
            'misp-galaxy:threat-actor="Cutting Kitten"', kept=False
        )

    def test_stix21_bundle_with_threat_actor_galaxy_on_the_event_too_as_tags(self):
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_on_the_event_too_as_tags(bundle, tag_name)

    def test_stix21_bundle_with_threat_actor_galaxy_on_the_event_too_as_tags_extension_syntax(self):
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_on_the_event_too_as_tags(bundle, tag_name)

    def test_stix21_bundle_with_custom_galaxy_on_the_event_too_as_tags(self):
        tag_name = 'misp-galaxy:tea-matrix="24430dc6-9c27-4b3c-a5e7-6dda478fffa0"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_custom_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_on_the_event_too_as_tags(bundle, tag_name)

    def test_stix21_bundle_with_custom_galaxy_on_the_event_too_as_tags_extension_syntax(self):
        tag_name = 'misp-galaxy:tea-matrix="24430dc6-9c27-4b3c-a5e7-6dda478fffa0"'
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_custom_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_on_the_event_too_as_tags(bundle, tag_name)

    def test_stix21_bundle_with_event_label_naming_no_cluster(self):
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_event_label_naming_no_cluster(
            bundle, 'misp-galaxy:threat-actor="Charming Kitten"', tag_name
        )

    def test_stix21_bundle_with_legacy_event_label_naming_no_cluster(self):
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_event_label_naming_no_cluster(
            bundle, 'misp-galaxy:stix-2.0-tool="Bar"', tag_name,
            event_tag='misp-galaxy:stix-tool="Bar"'
        )

    def test_stix21_cluster_tag_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_cluster_tag_round_trip(MISPtoSTIX21Parser)

    def test_stix21_cluster_tag_round_trip_as_tags(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_cluster_tag_round_trip_as_tags(MISPtoSTIX21Parser)

    def test_stix21_legacy_cluster_tag_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_legacy_cluster_tag_round_trip(MISPtoSTIX21Parser)

    def test_stix21_legacy_cluster_tag_round_trip_as_tags(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_legacy_cluster_tag_round_trip(
            MISPtoSTIX21Parser, galaxies_as_tags=True
        )

    def test_stix21_record_cluster_tagged_as_the_producer(self):
        # The event's producer tag is no Report or Grouping label: a
        # cluster tagged the same way stays on the record that holds it
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_record_cluster_tagged_as_the_producer(MISPtoSTIX21Parser)

    def test_stix21_reused_parser_does_not_leak_galaxy_clusters(self):
        # `_reset_bundle_state()` must clear `_clusters`/`_galaxies` so a parser
        # reused across documents does not carry one bundle's galaxy into the
        # event built from another. Bundle B reuses bundle A's cluster UUID
        # (cluster UUIDs are public) but defines its own value, so B's event must
        # show B's value - under the leak it silently inherits A's.
        from stix2.parsing import dict_to_stix2
        from misp_stix_converter import InternalSTIX2toMISPParser
        bundle_a = TestInternalSTIX21Bundles.get_bundle_with_custom_galaxy()
        b_dict = json.loads(bundle_a.serialize())
        b_dict['id'] = 'bundle--5b8e0f9a-0000-4000-8000-0000000000b0'
        for stix_object in b_dict['objects']:
            if stix_object['type'] == 'grouping':
                stix_object['id'] = 'grouping--5b8e0f9a-0000-4000-8000-0000000000b1'
            elif stix_object['type'] == 'x-misp-galaxy-cluster':
                stix_object['x_misp_value'] = 'LEAKED-B-ACTOR'
                stix_object['x_misp_description'] = 'only bundle B defines this'
        bundle_b = dict_to_stix2(b_dict, allow_custom=True)
        parser = InternalSTIX2toMISPParser()
        parser.load_stix_bundle(bundle_a)
        parser.parse_stix_bundle()
        parser.load_stix_bundle(bundle_b)
        parser.parse_stix_bundle()
        cluster = parser.misp_event.galaxies[0].clusters[0]
        self.assertEqual(cluster.value, 'LEAKED-B-ACTOR')

    def _check_reused_parser_does_not_resolve_undefined_galaxy_cluster(
            self, bundle_a):
        # The galaxy cluster SDOs the parser loads must go the same way as the
        # clusters built from them: bundle B *referencing* a cluster id it never
        # defines must resolve against nothing, not against the object bundle A
        # loaded under that id. Otherwise B's event silently shows A's cluster
        # and B's dangling reference is never reported.
        from stix2.parsing import dict_to_stix2
        from misp_stix_converter import InternalSTIX2toMISPParser
        custom = bundle_a.objects[-1]
        cluster_value = self._misp_type_value(custom, 'x_misp_value')
        b_dict = json.loads(bundle_a.serialize())
        b_dict['id'] = 'bundle--5b8e0f9a-0000-4000-8000-0000000000c0'
        b_dict['objects'] = [
            stix_object for stix_object in b_dict['objects']
            if stix_object['type'] != custom['type']
        ]
        for stix_object in b_dict['objects']:
            if stix_object['type'] == 'grouping':
                stix_object['id'] = 'grouping--5b8e0f9a-0000-4000-8000-0000000000c1'
        bundle_b = dict_to_stix2(b_dict, allow_custom=True)
        parser = InternalSTIX2toMISPParser()
        parser.load_stix_bundle(bundle_a)
        parser.parse_stix_bundle()
        self.assertEqual(
            parser.misp_event.galaxies[0].clusters[0].value, cluster_value
        )
        parser.load_stix_bundle(bundle_b)
        parser.parse_stix_bundle()
        event = parser.misp_event
        self.assertEqual(len(event.galaxies), 0)
        tag_names = {tag.name for tag in event.tags}
        self.assertFalse(
            [tag for tag in tag_names if cluster_value in tag]
        )
        self.assertIn(
            'Error loading the STIX object of type custom-galaxy-cluster',
            parser.errors[b_dict['id']]
        )

    def test_stix21_reused_parser_does_not_resolve_undefined_galaxy_cluster(self):
        self._check_reused_parser_does_not_resolve_undefined_galaxy_cluster(
            TestInternalSTIX21Bundles.get_bundle_with_custom_galaxy()
        )

    def test_stix21_reused_parser_does_not_resolve_undefined_galaxy_cluster_extension_syntax(self):
        self._check_reused_parser_does_not_resolve_undefined_galaxy_cluster(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_custom_galaxy()
        )

    def test_stix21_reused_parser_does_not_leak_indicator_references(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_reused_parser_does_not_leak_indicator_references(
            MISPtoSTIX21Parser
        )

    def test_stix21_parser_handles_objectless_bundle(self):
        # a direct API consumer (e.g. MISP core) can hand the parser a bundle
        # whose objects all failed validation - STIX 2.1 then omits `objects`
        # - and iterating `bundle.objects` raised AttributeError instead of
        # yielding an empty conversion.
        from stix2.v21.bundle import Bundle as Bundle_v21
        bundle = Bundle_v21(
            id='bundle--5b8e0f9a-0000-4000-8000-0000000000e1', allow_custom=True
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self.assertEqual(len(event.attributes), 0)
        self.assertEqual(len(event.objects), 0)

    def _check_bundle_with_stix_galaxy(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, stix_galaxy = self._bundle_objects(bundle)
        self._check_misp_event_features_from_grouping(event, grouping)
        galaxy = event.galaxies[0]
        cluster = galaxy.clusters[0]
        self._check_shipped_galaxy(galaxy, 'stix-malware')
        self.assertEqual(cluster.type, 'stix-malware')
        self.assertEqual(cluster.uuid, stix_galaxy['id'].split('--')[1])
        self.assertEqual(cluster.meta['spec_version'], '2.1')
        self.assertEqual(
            cluster.value, self._misp_type_value(stix_galaxy, 'x_misp_value')
        )
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:stix-malware="{cluster.uuid}"', tag_names)
        self.assertNotIn(f'misp-galaxy:stix-malware="{cluster.value}"', tag_names)

    def test_stix21_bundle_with_stix_galaxy(self):
        self._check_bundle_with_stix_galaxy(
            TestInternalSTIX21Bundles.get_bundle_with_stix_galaxy()
        )

    def test_stix21_bundle_with_stix_galaxy_extension_syntax(self):
        self._check_bundle_with_stix_galaxy(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_stix_galaxy()
        )

    def test_stix21_bundle_with_legacy_acs_marking_galaxies(self):
        self._check_bundle_with_legacy_acs_marking_galaxies(
            TestInternalSTIX21Bundles.get_bundle_with_legacy_acs_marking_galaxies()
        )

    def test_stix21_stix_galaxies_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        from .test_events import get_event_with_stix_location_galaxy
        # Clusters of STIX 2.0 objects, through the STIX 2.1 export, and a
        # Location, which only STIX 2.1 has
        self._check_stix_galaxies_round_trip(
            MISPtoSTIX21Parser, *self._stix_galaxy_events('2.0'),
            get_event_with_stix_location_galaxy()
        )

    def test_stix21_legacy_galaxies_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_legacy_galaxies_round_trip(MISPtoSTIX21Parser)

    def test_stix21_legacy_galaxies_round_trip_as_tags(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_legacy_galaxies_round_trip_as_tags(MISPtoSTIX21Parser)

    def test_stix21_carried_galaxy_uuid_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_carried_galaxy_uuid_round_trip(MISPtoSTIX21Parser)

    def test_stix21_ignored_galaxy_uuid(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._check_ignored_galaxy_uuid(MISPtoSTIX21Parser)

    def test_stix21_acs_marking_round_trip(self):
        from misp_stix_converter import (
            InternalSTIX2toMISPParser, MISPtoSTIX21Parser)
        from pymisp import MISPEvent
        from .test_events import (
            get_event_with_acs_marking_galaxy,
            get_event_with_stix_acs_marking_galaxy)
        # A cluster of the Legacy STIX Galaxy goes out as one of the STIX
        # Galaxy does, so both come back in the STIX Galaxy, with the STIX
        # version of the marking definition they went out as
        for content in (get_event_with_acs_marking_galaxy(),
                        get_event_with_stix_acs_marking_galaxy()):
            event = MISPEvent()
            event.from_dict(**content)
            [cluster] = event.galaxies[0].clusters
            with self.subTest(cluster.type):
                export_parser = MISPtoSTIX21Parser()
                export_parser.parse_misp_event(event)
                self.assertIn(
                    f'marking-definition--{cluster.uuid}',
                    [
                        stix_object.id
                        for stix_object in export_parser.bundle.objects
                    ]
                )
                self.parser = InternalSTIX2toMISPParser()
                self.parser.load_stix_bundle(export_parser.bundle)
                self.parser.parse_stix_bundle()
                [galaxy] = self.parser.misp_event.galaxies
                [imported_cluster] = galaxy.clusters
                self._check_shipped_galaxy(galaxy, 'stix-acs-marking')
                self.assertEqual(imported_cluster.uuid, cluster.uuid)
                self.assertEqual(imported_cluster.type, 'stix-acs-marking')
                self.assertEqual(imported_cluster.meta['spec_version'], '2.1')
                self.assertEqual(dict(self.parser.errors), {})

    def _check_bundle_with_galaxy_embedded_in_attribute(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, report, attack_pattern, course_of_action, _, malware,
         _, _) = self._bundle_objects(bundle)
        attribute = self._check_misp_event_features(event, report)[0]
        for galaxy in attribute.galaxies:
            if galaxy['type'] == 'mitre-attack-pattern':
                self._check_galaxy_fields_with_external_id(
                    galaxy, attack_pattern, 'mitre-attack-pattern',
                    'MITRE ATT&CK Techniques'
                )
                self.assertEqual(
                    galaxy.clusters[0].meta['external_id'],
                    attack_pattern.external_references[0].external_id
                )
            elif galaxy['type'] == 'mitre-course-of-action':
                self._check_galaxy_fields(
                    galaxy, course_of_action, 'mitre-course-of-action',
                    'MITRE ATT&CK Mitigations'
                )
            else:
                self.fail(f"Wrong MISP Galaxy type: {galaxy['type']}")
        attr_tag_names = {tag.name for tag in attribute.tags}
        for galaxy in attribute.galaxies:
            cluster = galaxy.clusters[0]
            self.assertIn(
                f'misp-galaxy:{cluster.type}="{cluster.value}"', attr_tag_names
            )
        self.assertEqual(len(event.galaxies), 1)
        galaxy = event.galaxies[0]
        self._check_galaxy_fields(
            galaxy, malware, 'mitre-malware', 'MITRE ATT&CK Malware'
        )
        cluster = galaxy.clusters[0]
        self.assertEqual(cluster.meta['is_family'], malware.is_family)
        event_tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', event_tag_names)

    def test_stix21_bundle_with_galaxy_embedded_in_attribute(self):
        self._check_bundle_with_galaxy_embedded_in_attribute(
            TestInternalSTIX21Bundles.get_bundle_with_galaxy_embedded_in_attribute()
        )

    def test_stix21_bundle_with_galaxy_embedded_in_attribute_extension_syntax(self):
        self._check_bundle_with_galaxy_embedded_in_attribute(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_galaxy_embedded_in_attribute()
        )

    def test_stix21_bundle_with_intrusion_set_galaxy(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_intrusion_set_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, intrusion_set = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        galaxy = event.galaxies[0]
        self._check_intrusion_set_galaxy(galaxy, intrusion_set)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)
        self._populate_galaxy_documentation(
            galaxy=event.galaxies[0], intrusion_set=intrusion_set
        )

    def _check_bundle_with_location_galaxies(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, location1, location2 = self._bundle_objects(bundle)
        self._check_misp_event_features_from_grouping(event, grouping)
        country, region = event.galaxies
        self._check_galaxy_fields(country, location1, 'country', 'Country')
        meta = country.clusters[0].meta
        self.assertEqual(
            sorted(meta),
            [
                'Capital', 'Continent', 'CurrencyCode', 'CurrencyName', 'ISO',
                'ISO3', 'Languages', 'Population', 'tld'
            ]
        )
        for field, value in meta.items():
            self.assertEqual(
                value, self._custom_value(location1, f'x_misp_{field}')
            )
        cluster = region.clusters[0]
        self._assert_multiple_equal(region.type, cluster.type, 'region')
        self.assertEqual(region.name, 'Regions UN M49')
        self.assertEqual(cluster.value, f'154 - {location2.name}')
        self.assertEqual(cluster.description, location2.description)
        self.assertEqual(
            region.clusters[0].meta['subregion'],
            self._custom_value(location2, 'x_misp_subregion')
        )
        tag_names = {tag.name for tag in event.tags}
        for galaxy in (country, region):
            cluster = galaxy.clusters[0]
            self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)

    def test_stix21_bundle_with_location_galaxies(self):
        self._check_bundle_with_location_galaxies(
            TestInternalSTIX21Bundles.get_bundle_with_location_galaxies()
        )

    def test_stix21_bundle_with_location_galaxies_extension_syntax(self):
        self._check_bundle_with_location_galaxies(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_location_galaxies()
        )

    def _check_bundle_with_malformed_galaxy_labels(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, malware = self._bundle_objects(bundle)
        self._check_misp_event_features_from_grouping(event, grouping)
        # The galaxy is the one the type label names, name label or not.
        self._check_malware_galaxy(event.galaxies[0], malware)
        self._check_galaxy_without_name_label(malware, self.parser.warnings)

    def test_stix21_bundle_with_malformed_galaxy_labels(self):
        self._check_bundle_with_malformed_galaxy_labels(
            TestInternalSTIX21Bundles.get_bundle_with_malformed_galaxy_labels(
                ['misp:galaxy-type="mitre-malware"']
            )
        )

    def test_stix21_bundle_with_malformed_galaxy_labels_extension_syntax(self):
        self._check_bundle_with_malformed_galaxy_labels(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_malformed_galaxy_labels(
                ['misp:galaxy-type="mitre-malware"']
            )
        )

    def _check_bundle_with_metacharacters_in_galaxy_cluster_value(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        cluster = event.galaxies[0].clusters[0]
        # The cluster keeps the value the bundle sent: what a tag cannot carry
        # is not censored, the tag names the cluster by its uuid instead - the
        # only value that keeps MISP's cluster-to-tag match working.
        self.assertIn(SMUGGLING_TAG_VALUE, cluster.value)
        tags = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:mitre-malware="{cluster.uuid}"', tags)
        self.assertNotIn(
            f'misp-galaxy:mitre-malware="{SMUGGLING_TAG_VALUE}"', tags
        )
        self._check_cluster_tag_by_uuid_warning(
            cluster.value, cluster.uuid, self.parser.warnings
        )

    def test_stix21_bundle_with_metacharacters_in_galaxy_cluster_value(self):
        self._check_bundle_with_metacharacters_in_galaxy_cluster_value(
            TestInternalSTIX21Bundles.get_bundle_with_metacharacters_in_galaxy_name()
        )

    def test_stix21_bundle_with_metacharacters_in_galaxy_cluster_value_extension_syntax(self):
        self._check_bundle_with_metacharacters_in_galaxy_cluster_value(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_metacharacters_in_galaxy_name()
        )

    def _check_bundle_with_metacharacters_in_galaxy_name_as_tags(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(galaxies_as_tags=True)
        event = self.parser.misp_event
        # The galaxy name asks for taxonomy entries of its own inside the tag
        # it is written into: what the event gets is one tag.
        tags = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:mitre-malware="{SANITISED_TAG_VALUE}"', tags)
        self.assertNotIn(
            f'misp-galaxy:mitre-malware="{SMUGGLING_TAG_VALUE}"', tags
        )
        self._check_sanitised_tag_warning(
            SMUGGLING_TAG_VALUE, SANITISED_TAG_VALUE, self.parser.warnings
        )

    def test_stix21_bundle_with_metacharacters_in_galaxy_name_as_tags(self):
        self._check_bundle_with_metacharacters_in_galaxy_name_as_tags(
            TestInternalSTIX21Bundles.get_bundle_with_metacharacters_in_galaxy_name()
        )

    def test_stix21_bundle_with_metacharacters_in_galaxy_name_as_tags_extension_syntax(self):
        self._check_bundle_with_metacharacters_in_galaxy_name_as_tags(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_metacharacters_in_galaxy_name()
        )

    def _check_bundle_with_metacharacters_in_galaxy_type_as_tags(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(galaxies_as_tags=True)
        event = self.parser.misp_event
        malware = bundle.objects[-1]
        # The predicate slot is the conversion's own grammar just as the value
        # slot is: a galaxy type label cannot write taxonomy entries either.
        tags = {tag.name for tag in event.tags}
        self.assertIn(
            f'misp-galaxy:{SANITISED_TAG_PREDICATE}="{malware.name}"', tags
        )
        self.assertNotIn(
            f'misp-galaxy:{SMUGGLING_TAG_PREDICATE}="{malware.name}"', tags
        )
        self._check_sanitised_tag_warning(
            SMUGGLING_TAG_PREDICATE, SANITISED_TAG_PREDICATE,
            self.parser.warnings
        )

    def test_stix21_bundle_with_metacharacters_in_galaxy_type_as_tags(self):
        self._check_bundle_with_metacharacters_in_galaxy_type_as_tags(
            TestInternalSTIX21Bundles.get_bundle_with_metacharacters_in_galaxy_type()
        )

    def test_stix21_bundle_with_metacharacters_in_galaxy_type_as_tags_extension_syntax(self):
        self._check_bundle_with_metacharacters_in_galaxy_type_as_tags(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_metacharacters_in_galaxy_type()
        )

    def _check_bundle_with_unusable_galaxy_type(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        malware = bundle.objects[-1]
        # The predicate slot the galaxy type label fills has nothing a tag can
        # be made of: the cluster is still created, and the tag that would name
        # it is dropped rather than written with an empty slot.
        cluster = event.galaxies[0].clusters[0]
        self.assertIn(malware.name, cluster.value)
        self.assertEqual(
            [tag.name for tag in event.tags
             if cluster.value in tag.name or cluster.uuid in tag.name], []
        )
        self._check_unusable_tag_warning(
            UNUSABLE_TAG_SLOT, self.parser.warnings
        )

    def test_stix21_bundle_with_unusable_galaxy_type(self):
        self._check_bundle_with_unusable_galaxy_type(
            TestInternalSTIX21Bundles.get_bundle_with_unusable_galaxy_type()
        )

    def test_stix21_bundle_with_unusable_galaxy_type_extension_syntax(self):
        self._check_bundle_with_unusable_galaxy_type(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_unusable_galaxy_type()
        )

    def _check_bundle_with_malformed_galaxy_labels_as_tags(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(galaxies_as_tags=True)
        event = self.parser.misp_event
        malware = bundle.objects[-1]
        self.assertIn(
            f'misp-galaxy:mitre-malware="{malware.name}"',
            {tag.name for tag in event.tags}
        )

    def test_stix21_bundle_with_malformed_galaxy_labels_as_tags(self):
        self._check_bundle_with_malformed_galaxy_labels_as_tags(
            TestInternalSTIX21Bundles.get_bundle_with_malformed_galaxy_labels(
                ['misp:galaxy-type="mitre-malware"']
            )
        )

    def test_stix21_bundle_with_malformed_galaxy_labels_as_tags_extension_syntax(self):
        self._check_bundle_with_malformed_galaxy_labels_as_tags(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_malformed_galaxy_labels(
                ['misp:galaxy-type="mitre-malware"']
            )
        )

    def _check_bundle_with_undefined_galaxy_labels(self, get_bundle):
        # `get_bundle` builds the bundle carrying the galaxy with the labels
        # it is given
        for labels in (['misp:galaxy-name="Malware"'],
                       ['misp:galaxy-type=""']):
            with self.subTest(labels=labels):
                self.setUp()
                bundle = get_bundle(labels)
                self.parser.load_stix_bundle(bundle)
                self.parser.parse_stix_bundle()
                self._check_galaxy_with_undefined_labels(
                    self.parser.misp_event, bundle.objects[-1],
                    self.parser.errors
                )

    def test_stix21_bundle_with_undefined_galaxy_labels(self):
        self._check_bundle_with_undefined_galaxy_labels(
            TestInternalSTIX21Bundles.get_bundle_with_malformed_galaxy_labels
        )

    def test_stix21_bundle_with_undefined_galaxy_labels_extension_syntax(self):
        self._check_bundle_with_undefined_galaxy_labels(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_malformed_galaxy_labels
        )

    def _check_bundle_with_nameless_country_galaxy(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        location = bundle.objects[-1]
        # A country cluster takes its value straight from the name, so a
        # nameless Location falls back to the object id.
        cluster = event.galaxies[0].clusters[0]
        self.assertEqual(cluster.value, location.id)
        self.assertFalse(self.parser.errors)

    def test_stix21_bundle_with_nameless_country_galaxy(self):
        self._check_bundle_with_nameless_country_galaxy(
            TestInternalSTIX21Bundles.get_bundle_with_nameless_country_galaxy()
        )

    def test_stix21_bundle_with_nameless_country_galaxy_extension_syntax(self):
        self._check_bundle_with_nameless_country_galaxy(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_nameless_country_galaxy()
        )

    def _check_bundle_with_nameless_malware_galaxy(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        malware = bundle.objects[-1]
        # A galaxy malware without a name converts under the object id
        # fallback instead of being dropped with a traceback as its record.
        # The cluster value also carries the external id the meta fields
        # append, hence the containment check.
        cluster = event.galaxies[0].clusters[0]
        self.assertIn(malware.id, cluster.value)
        self.assertFalse(self.parser.errors)

    def test_stix21_bundle_with_nameless_malware_galaxy(self):
        self._check_bundle_with_nameless_malware_galaxy(
            TestInternalSTIX21Bundles.get_bundle_with_nameless_malware_galaxy()
        )

    def test_stix21_bundle_with_nameless_malware_galaxy_extension_syntax(self):
        self._check_bundle_with_nameless_malware_galaxy(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_nameless_malware_galaxy()
        )

    def _check_bundle_with_nameless_malware_galaxy_as_tags(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(galaxies_as_tags=True)
        event = self.parser.misp_event
        malware = bundle.objects[-1]
        # The tag the galaxy is written into carries the object id fallback
        # in its value slot - never a traceback as the recorded error.
        self.assertIn(
            f'misp-galaxy:mitre-malware="{malware.id}"',
            {tag.name for tag in event.tags}
        )
        self.assertFalse(self.parser.errors)

    def test_stix21_bundle_with_nameless_malware_galaxy_as_tags(self):
        self._check_bundle_with_nameless_malware_galaxy_as_tags(
            TestInternalSTIX21Bundles.get_bundle_with_nameless_malware_galaxy()
        )

    def test_stix21_bundle_with_nameless_malware_galaxy_as_tags_extension_syntax(self):
        self._check_bundle_with_nameless_malware_galaxy_as_tags(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_nameless_malware_galaxy()
        )

    def _check_bundle_with_nameless_region_galaxy(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        # A region cluster keeps its mapped region value - the name is only
        # the mapping's fallback, which no longer crashes when it is missing.
        cluster = event.galaxies[0].clusters[0]
        self.assertEqual(cluster.value, '154 - Northern Europe')
        self.assertFalse(self.parser.errors)

    def test_stix21_bundle_with_nameless_region_galaxy(self):
        self._check_bundle_with_nameless_region_galaxy(
            TestInternalSTIX21Bundles.get_bundle_with_nameless_region_galaxy()
        )

    def test_stix21_bundle_with_nameless_region_galaxy_extension_syntax(self):
        self._check_bundle_with_nameless_region_galaxy(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_nameless_region_galaxy()
        )

    def _check_bundle_with_malware_galaxy(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, malware = self._bundle_objects(bundle)
        self._check_misp_event_features_from_grouping(event, grouping)
        galaxy = event.galaxies[0]
        self._check_malware_galaxy(galaxy, malware)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)
        if documented:
            self._populate_galaxy_documentation(
                galaxy=event.galaxies[0], malware=malware
            )

    def test_stix21_bundle_with_malware_galaxy(self):
        self._check_bundle_with_malware_galaxy(
            TestInternalSTIX21Bundles.get_bundle_with_malware_galaxy()
        )

    def test_stix21_bundle_with_malware_galaxy_extension_syntax(self):
        self._check_bundle_with_malware_galaxy(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_malware_galaxy(),
            documented=True
        )

    def test_stix21_bundle_with_sector_galaxy(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_sector_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, identity = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        galaxy = event.galaxies[0]
        self._check_sector_galaxy(galaxy, identity)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)
        self._populate_galaxy_documentation(
            galaxy=event.galaxies[0], identity=identity
        )

    def _check_bundle_with_threat_actor_galaxy(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, threat_actor = self._bundle_objects(bundle)
        self._check_misp_event_features_from_grouping(event, grouping)
        galaxy = event.galaxies[0]
        self._check_threat_actor_galaxy(galaxy, threat_actor)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)
        if documented:
            self._populate_galaxy_documentation(
                galaxy=event.galaxies[0], threat_actor=threat_actor
            )

    def test_stix21_bundle_with_threat_actor_galaxy(self):
        self._check_bundle_with_threat_actor_galaxy(
            TestInternalSTIX21Bundles.get_bundle_with_threat_actor_galaxy()
        )

    def test_stix21_bundle_with_threat_actor_galaxy_extension_syntax(self):
        self._check_bundle_with_threat_actor_galaxy(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_threat_actor_galaxy(),
            documented=True
        )

    def _check_bundle_with_tool_galaxy(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, tool = self._bundle_objects(bundle)
        self._check_misp_event_features_from_grouping(event, grouping)
        galaxy = event.galaxies[0]
        self._check_tool_galaxy(galaxy, tool)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)
        if documented:
            self._populate_galaxy_documentation(
                galaxy=event.galaxies[0], tool=tool
            )

    def test_stix21_bundle_with_tool_galaxy(self):
        self._check_bundle_with_tool_galaxy(
            TestInternalSTIX21Bundles.get_bundle_with_tool_galaxy()
        )

    def test_stix21_bundle_with_tool_galaxy_extension_syntax(self):
        self._check_bundle_with_tool_galaxy(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_tool_galaxy(),
            documented=True
        )

    def test_stix21_bundle_with_vulnerability_galaxy(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_vulnerability_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, vulnerability = bundle.objects
        self._check_misp_event_features_from_grouping(event, grouping)
        galaxy = event.galaxies[0]
        self._check_vulnerability_galaxy(galaxy, vulnerability)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)
        self._populate_galaxy_documentation(
            galaxy=event.galaxies[0], vulnerability=vulnerability
        )

    ############################################################################
    #                        MISP OBJECTS IMPORT TESTS.                        #
    ############################################################################

    def _check_bundle_with_account_indicator_objects(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, gitlab_indicator, telegram_indicator = self._bundle_objects(bundle)
        gitlab, telegram = self._check_misp_event_features_from_grouping(event, grouping)
        gitlab_pattern = self._check_indicator_object(gitlab, gitlab_indicator)
        self._check_gitlab_user_indicator_object(gitlab.attributes, gitlab_pattern)
        if documented:
            self._populate_documentation(
                misp_object = json.loads(gitlab.to_json()),
                indicator = gitlab_indicator
            )
        telegram_pattern = self._check_indicator_object(telegram, telegram_indicator)
        self._check_telegram_account_indicator_object(telegram.attributes, telegram_pattern)
        if documented:
            self._populate_documentation(
                misp_object = json.loads(telegram.to_json()),
                indicator = telegram_indicator
            )

    def test_stix21_bundle_with_account_indicator_objects(self):
        self._check_bundle_with_account_indicator_objects(
            TestInternalSTIX21Bundles.get_bundle_with_account_indicator_objects()
        )

    def test_stix21_bundle_with_account_indicator_objects_extension_syntax(self):
        self._check_bundle_with_account_indicator_objects(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_account_indicator_objects(),
            documented=True
        )

    def _check_bundle_with_account_observable_objects(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, gitlab_od, gitlab_o, gitlab_ind, gitlab_rel,
         telegram_od, telegram_o, telegram_ind, telegram_rel) = self._bundle_objects(bundle)
        gitlab, telegram = self._check_misp_event_features_from_grouping(event, grouping)
        gitlab_ref = self._check_observed_data_object(gitlab, gitlab_od)[0]
        gitlab_pattern = self._get_compiled_pattern(gitlab_ind)
        self._assert_multiple_equal(
            gitlab.uuid, gitlab_o.id.split('--')[1],
            gitlab_ref.split('--')[1], gitlab_ind.id.split('--')[1]
        )
        self._check_gitlab_user_observable_object(gitlab.attributes, gitlab_o, gitlab_pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(gitlab.to_json()),
                observed_data=[gitlab_od, gitlab_o, gitlab_ind, gitlab_rel]
            )
        telegram_ref = self._check_observed_data_object(telegram, telegram_od)[0]
        telegram_pattern = self._get_compiled_pattern(telegram_ind)
        self._assert_multiple_equal(
            telegram.uuid, telegram_o.id.split('--')[1],
            telegram_ref.split('--')[1], telegram_ind.id.split('--')[1]
        )
        self._check_telegram_account_observable_object(telegram.attributes, telegram_o, telegram_pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(telegram.to_json()),
                observed_data=[telegram_od, telegram_o, telegram_ind, telegram_rel]
            )

    def test_stix21_bundle_with_account_observable_objects(self):
        self._check_bundle_with_account_observable_objects(
            TestInternalSTIX21Bundles.get_bundle_with_account_observable_objects()
        )

    def test_stix21_bundle_with_account_observable_objects_extension_syntax(self):
        self._check_bundle_with_account_observable_objects(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_account_observable_objects(),
            documented=True
        )

    def _check_bundle_with_account_with_attachment_indicator_objects(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, facebook_i, github_i, parler_i, reddit_i, twitter_i, user_i = self._bundle_objects(bundle)
        facebook, github, parler, reddit, twitter, user_account = self._check_misp_event_features_from_grouping(event, grouping)
        facebook_pattern = self._check_indicator_object(facebook, facebook_i)
        self._check_facebook_account_indicator_object(facebook.attributes, facebook_pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(facebook.to_json()), indicator=facebook_i
            )
        github_pattern = self._check_indicator_object(github, github_i)
        self._check_github_user_indicator_object(github.attributes, github_pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(github.to_json()), indicator=github_i
            )
        parler_pattern = self._check_indicator_object(parler, parler_i)
        self._check_parler_account_indicator_object(parler.attributes, parler_pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(parler.to_json()), indicator=parler_i
            )
        reddit_pattern = self._check_indicator_object(reddit, reddit_i)
        self._check_reddit_account_indicator_object(reddit.attributes, reddit_pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(reddit.to_json()), indicator=reddit_i
            )
        twitter_pattern = self._check_indicator_object(twitter, twitter_i)
        self._check_twitter_account_indicator_object(twitter.attributes, twitter_pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(twitter.to_json()), indicator=twitter_i
            )
        user_account_pattern = self._check_indicator_object(user_account, user_i)
        self._check_user_account_indicator_object(
            user_account.attributes, user_account_pattern[1:-1].split(' AND ')
        )
        if documented:
            self._populate_documentation(
                misp_object=json.loads(user_account.to_json()), indicator=user_i
            )

    def test_stix21_bundle_with_account_with_attachment_indicator_objects(self):
        self._check_bundle_with_account_with_attachment_indicator_objects(
            TestInternalSTIX21Bundles.get_bundle_with_account_with_attachment_indicator_objects()
        )

    def test_stix21_bundle_with_account_with_attachment_indicator_objects_extension_syntax(self):
        self._check_bundle_with_account_with_attachment_indicator_objects(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_account_with_attachment_indicator_objects(),
            documented=True
        )

    def _check_bundle_with_account_with_attachment_observable_objects(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, fb_od, fb_o, fb_ind, fb_rel, gh_od, gh_o, gh_ind, gh_rel,
         par_od, par_o, par_ind, par_rel, red_od, red_o, red_ind, red_rel,
         tw_od, tw_o, tw_ind, tw_rel, user_od, user_o, user_ind, user_rel) = self._bundle_objects(bundle)
        facebook, github, parler, reddit, twitter, user_account = self._check_misp_event_features_from_grouping(event, grouping)
        facebook_ref = self._check_observed_data_object(facebook, fb_od)[0]
        fb_pattern = self._get_compiled_pattern(fb_ind)
        self._assert_multiple_equal(
            facebook.uuid, fb_od.id.split('--')[1],
            facebook_ref.split('--')[1], fb_ind.id.split('--')[1]
        )
        self._check_facebook_account_observable_object(facebook.attributes, fb_o, fb_pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(facebook.to_json()),
                observed_data=[fb_od, fb_o, fb_ind, fb_rel]
            )
        github_ref = self._check_observed_data_object(github, gh_od)[0]
        gh_pattern = self._get_compiled_pattern(gh_ind)
        self._assert_multiple_equal(
            github.uuid, gh_o.id.split('--')[1],
            github_ref.split('--')[1], gh_ind.id.split('--')[1]
        )
        self._check_github_user_observable_object(github.attributes, gh_o, gh_pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(github.to_json()),
                observed_data=[gh_od, gh_o, gh_ind, gh_rel]
            )
        parler_ref = self._check_observed_data_object(parler, par_od)[0]
        par_pattern = self._get_compiled_pattern(par_ind)
        self._assert_multiple_equal(
            parler.uuid, par_o.id.split('--')[1],
            parler_ref.split('--')[1], par_ind.id.split('--')[1]
        )
        self._check_parler_account_observable_object(parler.attributes, par_o, par_pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(parler.to_json()),
                observed_data=[par_od, par_o, par_ind, par_rel]
            )
        reddit_ref = self._check_observed_data_object(reddit, red_od)[0]
        red_pattern = self._get_compiled_pattern(red_ind)
        self._assert_multiple_equal(
            reddit.uuid, red_o.id.split('--')[1],
            reddit_ref.split('--')[1], red_ind.id.split('--')[1]
        )
        self._check_reddit_account_observable_object(reddit.attributes, red_o, red_pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(reddit.to_json()),
                observed_data=[red_od, red_o, red_ind, red_rel]
            )
        twitter_ref = self._check_observed_data_object(twitter, tw_od)[0]
        tw_pattern = self._get_compiled_pattern(tw_ind)
        self._assert_multiple_equal(
            twitter.uuid, tw_o.id.split('--')[1],
            twitter_ref.split('--')[1], tw_ind.id.split('--')[1]
        )
        self._check_twitter_account_observable_object(twitter.attributes, tw_o, tw_pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(twitter.to_json()),
                observed_data=[tw_od, tw_o, tw_ind, tw_rel]
            )
        user_account_ref = self._check_observed_data_object(user_account, user_od)[0]
        user_pattern = self._get_compiled_pattern(user_ind)
        self._assert_multiple_equal(
            user_account.uuid, user_o.id.split('--')[1],
            user_account_ref.split('--')[1], user_ind.id.split('--')[1]
        )
        username, account_type, password, display_name, user_id, last_changed, *attributes = user_account.attributes
        self._check_user_account_observable_object(
            user_o, user_pattern, username, account_type, display_name, user_id, *attributes
        )
        self.assertEqual(password.type, 'text')
        self.assertEqual(password.object_relation, 'password')
        self.assertEqual(password.value, user_o.credential)
        self.assertEqual(last_changed.type, 'datetime')
        self.assertEqual(last_changed.object_relation, 'password_last_changed')
        self.assertEqual(last_changed.value, user_o.credential_last_changed)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(user_account.to_json()),
                observed_data=[user_od, user_o, user_ind, user_rel]
            )

    def test_stix21_bundle_with_account_with_attachment_observable_objects(self):
        self._check_bundle_with_account_with_attachment_observable_objects(
            TestInternalSTIX21Bundles.get_bundle_with_account_with_attachment_observable_objects()
        )

    def test_stix21_bundle_with_account_with_attachment_observable_objects_extension_syntax(self):
        self._check_bundle_with_account_with_attachment_observable_objects(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_account_with_attachment_observable_objects(),
            documented=True
        )

    def _check_bundle_with_android_app_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_android_app_indicator_object(misp_object.attributes, pattern)
        if documented:
            self._populate_documentation(
                misp_object = json.loads(misp_object.to_json()),
                indicator = indicator
            )

    def test_stix21_bundle_with_and_in_account_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_account_indicator_objects(),
            'John Doe'
        )

    def test_stix21_bundle_with_and_in_account_with_attachment_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_account_with_attachment_indicator_objects(),
            'Reddit account of the OctoCat'
        )

    def test_stix21_bundle_with_and_in_asn_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_asn_indicator_object(),
            'AS name'
        )

    def test_stix21_bundle_with_and_in_domain_ip_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_domain_ip_indicator_object(),
            '149.13.33.14'
        )

    def test_stix21_bundle_with_and_in_email_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_email_indicator_object(),
            'Email test subject'
        )

    def test_stix21_bundle_with_and_in_file_indicator_object_value(self):
        # The name of an attachment, closing the group comparing it
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_file_indicator_object(),
            'non'
        )

    def test_stix21_bundle_with_and_in_http_request_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_bundle_with_http_request_indicator_object(),
            'Mozilla Firefox'
        )

    def test_stix21_bundle_with_and_in_image_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_image_indicator_object(),
            'STIX'
        )

    def test_stix21_bundle_with_and_in_ip_port_indicator_object_value(self):
        # The domain, closing the group comparing it
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_bundle_with_ip_port_indicator_object(),
            'circl.lu'
        )

    def test_stix21_bundle_with_and_in_lnk_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_lnk_indicator_object(),
            '/var/www/MISP/app/files/scripts/tmp'
        )

    def test_stix21_bundle_with_and_in_mutex_indicator_object_value(self):
        # The reader the objects with no reader of their own share
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_mutex_indicator_object(),
            'Test mutex on unix'
        )

    def test_stix21_bundle_with_and_in_netflow_indicator_object_value(self):
        # The source address, inside the group comparing it
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_bundle_with_netflow_indicator_object(),
            '1.2.3.4'
        )

    def test_stix21_bundle_with_and_in_network_connection_indicator_object_value(self):
        # The domain, closing the group comparing it
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_bundle_with_network_connection_indicator_object(),
            'circl.lu'
        )

    def test_stix21_bundle_with_and_in_pe_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_pe_indicator_object(),
            'PuTTy suite'
        )

    def test_stix21_bundle_with_and_in_process_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_process_indicator_object(),
            'TestProcess'
        )

    def test_stix21_bundle_with_and_in_registry_key_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_registry_key_indicator_object(),
            'RegistryName'
        )

    def test_stix21_bundle_with_and_in_registry_key_value_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_bundle_with_registry_key_value_indicator_object(),
            'RegistryName'
        )

    def test_stix21_bundle_with_and_in_user_account_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_account_with_attachment_indicator_objects(),
            'Code Monkey'
        )

    def test_stix21_bundle_with_and_in_x509_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_x509_indicator_object(),
            'Issuer Name'
        )

    def test_stix21_bundle_with_android_app_indicator_object(self):
        self._check_bundle_with_android_app_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_android_app_indicator_object()
        )

    def test_stix21_bundle_with_android_app_indicator_object_extension_syntax(self):
        self._check_bundle_with_android_app_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_android_app_indicator_object(),
            documented=True
        )

    def _check_bundle_with_android_app_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, observable, indicator, relationship = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        observable_ref = self._check_observed_data_object(misp_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            misp_object.uuid, observable.id.split('--')[1],
            observable_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self._check_android_app_observable_object(misp_object.attributes, observable, pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                observed_data=[observed_data, observable, indicator, relationship]
            )

    def test_stix21_bundle_with_android_app_observable_object(self):
        self._check_bundle_with_android_app_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_android_app_observable_object()
        )

    def test_stix21_bundle_with_android_app_observable_object_extension_syntax(self):
        self._check_bundle_with_android_app_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_android_app_observable_object(),
            documented=True
        )

    def _check_bundle_with_annotation_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, note, observed_data, _, _, indicator = self._bundle_objects(bundle)
        note_object, ip_port_object, attribute = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(note_object.uuid, note.id.split('--')[1])
        self.assertEqual(note_object.name, 'annotation')
        content, attachment, note_type = note_object.attributes
        self.assertEqual(content.type, 'text')
        self.assertEqual(content.object_relation, 'text')
        self.assertEqual(content.value, note.content)
        self.assertEqual(attachment.type, 'attachment')
        self.assertEqual(attachment.object_relation, 'attachment')
        self.assertEqual(attachment.value, self._custom_value(note, 'x_misp_attachment')['value'])
        self.assertEqual(
            self._get_data_value(attachment.data),
            self._custom_value(note, 'x_misp_attachment')['data']
        )
        self.assertEqual(note_type.type, 'text')
        self.assertEqual(note_type.object_relation, 'type')
        self.assertEqual(note_type.value, self._custom_value(note, 'x_misp_type'))
        self.assertEqual(len(note_object.references), 2)
        ip_port_ref, attribute_ref = note_object.references
        self._assert_multiple_equal(
            ip_port_ref.referenced_uuid, ip_port_object.uuid,
            observed_data.id.split('--')[1]
        )
        self._assert_multiple_equal(
            attribute_ref.referenced_uuid, attribute.uuid,
            indicator.id.split('--')[1]
        )
        self._assert_multiple_equal(
            ip_port_ref.relationship_type,
            attribute_ref.relationship_type,
            'annotates'
        )
        if documented:
            self._populate_documentation(
                misp_object=json.loads(note_object.to_json()), note=note
            )

    def test_stix21_bundle_with_annotation_object(self):
        self._check_bundle_with_annotation_object(
            TestInternalSTIX21Bundles.get_bundle_with_annotation_object()
        )

    def test_stix21_bundle_with_annotation_object_extension_syntax(self):
        self._check_bundle_with_annotation_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_annotation_object(),
            documented=True
        )

    def _check_bundle_with_asn_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_asn_indicator_object(misp_object.attributes, pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_asn_indicator_object(self):
        self._check_bundle_with_asn_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_asn_indicator_object()
        )

    def test_stix21_bundle_with_asn_indicator_object_extension_syntax(self):
        self._check_bundle_with_asn_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_asn_indicator_object(),
            documented=True
        )

    def _check_bundle_with_asn_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, observable, indicator, relationship = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        observable_ref = self._check_observed_data_object(misp_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            misp_object.uuid, observable.id.split('--')[1],
            observable_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self._check_asn_observable_object(misp_object.attributes, observable, pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                observed_data=[observed_data, observable, indicator, relationship]
            )

    def test_stix21_bundle_with_asn_observable_object(self):
        self._check_bundle_with_asn_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_asn_observable_object()
        )

    def test_stix21_bundle_with_asn_observable_object_extension_syntax(self):
        self._check_bundle_with_asn_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_asn_observable_object(),
            documented=True
        )

    def _check_bundle_with_attack_pattern_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, attack_pattern = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_attack_pattern_object(misp_object, attack_pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                attack_pattern=attack_pattern
            )

    def test_stix21_bundle_with_attack_pattern_object(self):
        self._check_bundle_with_attack_pattern_object(
            TestInternalSTIX21Bundles.get_bundle_with_attack_pattern_object()
        )

    def test_stix21_bundle_with_attack_pattern_object_extension_syntax(self):
        self._check_bundle_with_attack_pattern_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_attack_pattern_object(),
            documented=True
        )

    def test_stix21_bundle_with_attack_pattern_object_with_references_extension_syntax(self):
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_attack_pattern_object_with_references()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(self.parser.errors, {})
        event = self.parser.misp_event
        _, grouping, attack_pattern = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        _, mitre_reference, other_reference = attack_pattern.external_references
        self._check_attack_pattern_object(
            misp_object, attack_pattern, mitre_reference, other_reference
        )

    def _check_bundle_with_course_of_action_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, course_of_action = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_course_of_action_object(misp_object, course_of_action)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                course_of_action=course_of_action
            )

    def test_stix21_bundle_with_course_of_action_object(self):
        self._check_bundle_with_course_of_action_object(
            TestInternalSTIX21Bundles.get_bundle_with_course_of_action_object()
        )

    def test_stix21_bundle_with_course_of_action_object_extension_syntax(self):
        self._check_bundle_with_course_of_action_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_course_of_action_object(),
            documented=True
        )

    def _check_bundle_with_cpe_asset_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_cpe_asset_indicator_object(misp_object.attributes, pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_cpe_asset_indicator_object(self):
        self._check_bundle_with_cpe_asset_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_cpe_asset_indicator_object()
        )

    def test_stix21_bundle_with_cpe_asset_indicator_object_extension_syntax(self):
        self._check_bundle_with_cpe_asset_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_cpe_asset_indicator_object(),
            documented=True
        )

    def _check_bundle_with_cpe_asset_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, observable, indicator, relationship = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        observable_ref = self._check_observed_data_object(misp_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            misp_object.uuid, observable.id.split('--')[1],
            observable_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self._check_cpe_asset_observable_object(misp_object.attributes, observable, pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                observed_data=[observed_data, observable, indicator, relationship]
            )

    def test_stix21_bundle_with_cpe_asset_observable_object(self):
        self._check_bundle_with_cpe_asset_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_cpe_asset_observable_object()
        )

    def test_stix21_bundle_with_cpe_asset_observable_object_extension_syntax(self):
        self._check_bundle_with_cpe_asset_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_cpe_asset_observable_object(),
            documented=True
        )

    def _check_bundle_with_credential_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_credential_indicator_object(
            misp_object.attributes, pattern[1:-1].split(' AND ')
        )
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_credential_indicator_object(self):
        self._check_bundle_with_credential_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_credential_indicator_object()
        )

    def test_stix21_bundle_with_credential_indicator_object_extension_syntax(self):
        self._check_bundle_with_credential_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_credential_indicator_object(),
            documented=True
        )

    def _check_bundle_with_credential_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, observable, indicator, relationship = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        observable_ref = self._check_observed_data_object(misp_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            misp_object.uuid, observable.id.split('--')[1],
            observable_ref.split('--')[1], indicator.id.split('--')[1]
        )
        password = self._check_credential_observable_object(
            misp_object.attributes, observable, pattern
        )
        self.assertEqual(password.type, 'text')
        self.assertEqual(password.object_relation, 'password')
        self.assertEqual(password.value, observable.credential)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                observed_data=[observed_data, observable, indicator, relationship]
            )

    def test_stix21_bundle_with_credential_observable_object(self):
        self._check_bundle_with_credential_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_credential_observable_object()
        )

    def test_stix21_bundle_with_credential_observable_object_extension_syntax(self):
        self._check_bundle_with_credential_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_credential_observable_object(),
            documented=True
        )

    def _check_bundle_with_custom_object_with_injected_fields(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, custom_object = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_custom_object_injected_fields(
            misp_object, custom_object, self.parser.warnings
        )

    def test_stix21_bundle_with_custom_object_with_injected_fields(self):
        self._check_bundle_with_custom_object_with_injected_fields(
            TestInternalSTIX21Bundles.get_bundle_with_custom_object_with_injected_fields()
        )

    def test_stix21_bundle_with_custom_object_with_injected_fields_extension_syntax(self):
        self._check_bundle_with_custom_object_with_injected_fields(
            TestInternalSTIX21Bundles.get_bundle_with_custom_object_with_injected_fields_extension_syntax()
        )

    def _check_bundle_with_custom_object_with_invalid_name(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, custom_object = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_custom_object_invalid_name(
            misp_object, custom_object, self.parser.warnings
        )

    def test_stix21_bundle_with_custom_object_with_invalid_name(self):
        self._check_bundle_with_custom_object_with_invalid_name(
            TestInternalSTIX21Bundles.get_bundle_with_custom_object_with_invalid_name()
        )

    def test_stix21_bundle_with_custom_object_with_invalid_name_extension_syntax(self):
        self._check_bundle_with_custom_object_with_invalid_name(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_custom_object_with_invalid_name()
        )

    def _check_custom_object_name_traversing_out_of_the_templates(self, getter):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp_dir:
            traversal = self._plant_template_definition(tmp_dir)
            self._check_bundle_with_custom_object_with_invalid_name(
                getter(traversal)
            )

    def test_stix21_bundle_with_custom_object_name_traversing_out_of_the_templates(self):
        self._check_custom_object_name_traversing_out_of_the_templates(
            TestInternalSTIX21Bundles.get_bundle_with_custom_object_with_invalid_name
        )

    def test_stix21_bundle_with_custom_object_name_traversing_out_of_the_templates_extension_syntax(self):
        self._check_custom_object_name_traversing_out_of_the_templates(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_custom_object_with_invalid_name
        )

    def _check_bundle_with_custom_objects(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *custom_objects = self._bundle_objects(bundle)
        misp_objects = self._check_misp_event_features_from_grouping(event, grouping)
        self.assertEqual(len(misp_objects), len(custom_objects))
        for misp_object, custom_object in zip(misp_objects, custom_objects):
            self._check_custom_object(misp_object, custom_object)

    def test_stix21_bundle_with_custom_objects(self):
        self._check_bundle_with_custom_objects(
            TestInternalSTIX21Bundles.get_bundle_with_custom_objects()
        )

    def test_stix21_bundle_with_custom_objects_extension_syntax(self):
        self._check_bundle_with_custom_objects(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_custom_objects()
        )

    def _check_bundle_with_domain_ip_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_domain_ip_indicator_object(misp_object.attributes, pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_domain_ip_indicator_object(self):
        self._check_bundle_with_domain_ip_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_domain_ip_indicator_object()
        )

    def test_stix21_bundle_with_domain_ip_indicator_object_extension_syntax(self):
        self._check_bundle_with_domain_ip_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_domain_ip_indicator_object(),
            documented=True
        )

    def _check_bundle_with_domain_ip_leftovers_in_the_pattern(self, bundle):
        # A leftover's `to_ids` travels in the Merged Indicator's pattern
        # alone: the port it compares is one, the hostname it leaves out is not
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        domain, hostname, port, _ = self.parser.misp_event.objects[0].attributes
        self.assertEqual(domain.object_relation, 'domain')
        self.assertFalse(domain.to_ids)
        self.assertEqual(hostname.object_relation, 'hostname')
        self.assertFalse(hostname.to_ids)
        self.assertEqual(port.object_relation, 'port')
        self.assertTrue(port.to_ids)

    def test_stix21_bundle_with_domain_ip_leftovers_in_the_pattern(self):
        self._check_bundle_with_domain_ip_leftovers_in_the_pattern(
            TestInternalSTIX21Bundles.get_bundle_with_domain_ip_leftovers_in_the_pattern()
        )

    def test_stix21_bundle_with_domain_ip_leftovers_in_the_pattern_extension_syntax(self):
        self._check_bundle_with_domain_ip_leftovers_in_the_pattern(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_domain_ip_leftovers_in_the_pattern()
        )

    def _check_bundle_with_domain_ip_observable_objects(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, od1, domain1, ip1, ind1, rel1,
         od2, ip2, ip3, domain2, domain3, ind2, _) = self._bundle_objects(bundle)
        domain_ip1, domain_ip2 = self._check_misp_event_features_from_grouping(event, grouping)
        self._check_observed_data_object(domain_ip1, od1)
        self._assert_multiple_equal(
            domain_ip1.uuid, od1.id.split('--')[1], ind1.id.split('--')[1]
        )
        domain, hostname, port, ip = domain_ip1.attributes
        self.assertEqual(domain.type, 'domain')
        self.assertEqual(domain.object_relation, 'domain')
        self.assertEqual(domain.value, domain1.value)
        self.assertEqual(hostname.type, 'hostname')
        self.assertEqual(hostname.object_relation, 'hostname')
        self.assertEqual(
            hostname.value, self._custom_value(domain1, 'x_misp_hostname')
        )
        self.assertEqual(port.type, 'port')
        self.assertEqual(port.object_relation, 'port')
        self.assertEqual(
            port.value, self._custom_value(domain1, 'x_misp_port')
        )
        self.assertEqual(ip.type, 'ip-dst')
        self.assertEqual(ip.object_relation, 'ip')
        self.assertEqual(ip.value, ip1.value)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(domain_ip1.to_json()),
                observed_data=[od1, domain1, ip1, ind1, rel1],
            )
        self._check_observed_data_object(domain_ip2, od2)
        self._assert_multiple_equal(
            domain_ip2.uuid, od2.id.split('--')[1], ind2.id.split('--')[1]
        )
        domain1_a, ip1_a, ip2_a, domain2_a = domain_ip2.attributes
        for attribute, observable in zip((domain1_a, domain2_a), (domain2, domain3)):
            self.assertEqual(attribute.type, 'domain')
            self.assertEqual(attribute.object_relation, 'domain')
            self.assertEqual(attribute.value, observable.value)
        for attribute, observable in zip((ip1_a, ip2_a), (ip2, ip3)):
            self.assertEqual(attribute.type, 'ip-dst')
            self.assertEqual(attribute.object_relation, 'ip')
            self.assertEqual(attribute.value, observable.value)

    def test_stix21_bundle_with_domain_ip_observable_objects(self):
        self._check_bundle_with_domain_ip_observable_objects(
            TestInternalSTIX21Bundles.get_bundle_with_domain_ip_observable_objects()
        )

    def test_stix21_bundle_with_domain_ip_observable_objects_extension_syntax(self):
        self._check_bundle_with_domain_ip_observable_objects(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_domain_ip_observable_objects(),
            documented=True
        )

    def _check_bundle_with_email_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        email_pattern = self._get_parsed_email_pattern(self._check_indicator_object(misp_object, indicator))
        self._check_email_indicator_object(
            misp_object.attributes, email_pattern, indicator.id
        )
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_email_indicator_object(self):
        self._check_bundle_with_email_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_email_indicator_object()
        )

    def test_stix21_bundle_with_email_indicator_object_extension_syntax(self):
        self._check_bundle_with_email_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_email_indicator_object(),
            documented=True
        )

    def _check_bundle_with_email_observable_object_without_filename(
            self, bundle, attachment_type):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *_, file1, file2, _, _ = self._bundle_objects(bundle)
        email = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self.assertEqual(email.name, 'email')
        *_, attachment1, attachment2 = email.attributes
        self.assertEqual(attachment1.type, attachment_type)
        self.assertEqual(attachment1.object_relation, 'attachment')
        self.assertEqual(attachment1.value, file1.name)
        self.assertEqual(attachment2.type, 'email-attachment')
        self.assertEqual(attachment2.object_relation, 'attachment')
        self.assertEqual(attachment2.value, file2.name)

    def test_stix21_bundle_with_email_observable_object_bare_content_disposition(self):
        # A `Content-Disposition` value with no `;` separator (e.g. a bare
        # `attachment` with no filename param) must not crash the parser.
        self._check_bundle_with_email_observable_object_without_filename(
            TestInternalSTIX21Bundles.get_bundle_with_email_observable_object_bare_content_disposition(),
            'email-attachment'
        )

    def test_stix21_bundle_with_email_observable_object_without_content_disposition(self):
        self._check_bundle_with_email_observable_object_without_filename(
            TestInternalSTIX21Bundles.get_bundle_with_email_observable_object_without_content_disposition(),
            'attachment'
        )

    def _check_bundle_with_email_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, od, message, addr1, addr2, addr3, addr4, addr5,
         file1, file2, indicator, relationship) = self._bundle_objects(bundle)
        email = self._check_misp_event_features_from_grouping(event, grouping)[0]
        (_from, _from_dn, _to, _to_dn, cc1, cc1_dn, cc2, cc2_dn, bcc, bcc_dn, message_id,
         subject, boundary, user_agent, reply_to, x_mailer, *attachments) = email.attributes
        message_ref = self._check_observed_data_object(email, od)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            email.uuid, od.id.split('--')[1], message.id.split('--')[1],
            message_ref.split('--')[1], indicator.id.split('--')[1]
        )
        message_id = self._check_email_observable_object(
            (
                _from, _from_dn, _to, _to_dn, cc1, cc1_dn, cc2, cc2_dn, bcc, bcc_dn,
                subject, message_id, boundary, user_agent, reply_to, x_mailer,
                *attachments
            ),
            {observable.id: observable for observable in self._bundle_objects(bundle)[-10:-2]},
            pattern
        )
        self.assertEqual(message_id.type, 'email-message-id')
        self.assertEqual(message_id.object_relation, 'message-id')
        self.assertEqual(message_id.value, message.message_id)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(email.to_json()), observed_data=[
                    od, message, addr1, addr2, addr3, addr4, addr5,
                    file1, file2, indicator, relationship
                ]
            )

    def test_stix21_bundle_with_email_observable_object(self):
        self._check_bundle_with_email_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_email_observable_object()
        )

    def test_stix21_bundle_with_email_observable_object_extension_syntax(self):
        self._check_bundle_with_email_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_email_observable_object(),
            documented=True
        )

    def test_stix21_bundle_with_employee_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_employee_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, identity = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        employee_type = self._check_employee_object(misp_object, identity)
        self.assertEqual([employee_type.value], identity.roles)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), identity=identity
        )

    def test_stix21_bundle_with_employee_object_bare_contact_information(self):
        # A `contact_information` value with no `object_relation: value`
        # separator is kept whole, as a `contact_information` text attribute:
        # the sibling `_parse_identity_object_attributes` already tolerates
        # this shape by falling back to storing the raw string.
        from misp_stix_converter.tools import load_stix2_content
        identity_id = 'identity--a0c22599-9e58-4da4-96ac-7051603fa951'
        employee_id = 'identity--3f5a9e6c-1b2d-4c3e-8f9a-0b1c2d3e4f5a'
        grouping_id = 'grouping--6b1e2f3a-4c5d-4e6f-8a9b-0c1d2e3f4a5b'
        bundle = load_stix2_content(
            {
                'type': 'bundle',
                'id': 'bundle--f5e2c3d4-1a2b-4c3d-8e9f-0a1b2c3d4e5f',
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
                        'id': grouping_id, 'created_by_ref': identity_id,
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'MISP-STIX-Converter test event',
                        'context': 'suspicious-activity',
                        'labels': [
                            'Threat-Report',
                            'misp:tool="MISP-STIX-Converter"'
                        ],
                        'object_refs': [employee_id]
                    },
                    {
                        'type': 'identity', 'spec_version': '2.1',
                        'id': employee_id, 'created_by_ref': identity_id,
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'John Doe', 'identity_class': 'individual',
                        'contact_information': 'jdoe@example.com',
                        'roles': ['Human Resources'],
                        'labels': [
                            'misp:name="employee"',
                            'misp:meta-category="misc"'
                        ]
                    }
                ]
            }
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self.assertEqual(self.parser.errors, {})
        self.assertEqual(len(event.objects), 1)
        misp_object = event.objects[0]
        employee_type = self._check_employee_object_with_bare_contact_information(
            misp_object, bundle.objects[-1]
        )
        self.assertEqual(employee_type.value, 'Human Resources')

    def _check_bundle_with_file_and_pe_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        file_object, pe_object, section_object = self._check_misp_event_features_from_grouping(event, grouping)
        file_pattern, pe_pattern, section_pattern = self._get_parsed_file_and_pe_pattern(
            self._check_indicator_object(file_object, indicator)
        )
        self.assertEqual(pe_object.name, 'pe')
        self.assertEqual(pe_object.timestamp, indicator.modified)
        self.assertEqual(section_object.name, 'pe-section')
        self.assertEqual(section_object.timestamp, indicator.modified)
        self._check_single_file_indicator_object(file_object.attributes, file_pattern)
        self._check_pe_indicator_object(
            pe_object.attributes, pe_pattern, indicator.id
        )
        self._check_pe_section_indicator_object(
            section_object.attributes, section_pattern, indicator.id
        )
        if documented:
            self._populate_documentation(
                misp_object=[
                    json.loads(file_object.to_json()),
                    json.loads(pe_object.to_json()),
                    json.loads(section_object.to_json())
                ],
                indicator=indicator,
                name='File object with a Windows PE binary extension',
                summary='File object with a Windows PE binary extension'
            )

    def test_stix21_bundle_with_file_and_pe_indicator_object(self):
        self._check_bundle_with_file_and_pe_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_file_and_pe_indicator_object()
        )

    def test_stix21_bundle_with_file_and_pe_indicator_object_extension_syntax(self):
        self._check_bundle_with_file_and_pe_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_file_and_pe_indicator_object(),
            documented=True
        )

    def _check_bundle_with_file_and_pe_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, observable, indicator, relationship = self._bundle_objects(bundle)
        file_object, pe_object, section_object = self._check_misp_event_features_from_grouping(event, grouping)
        file_ref = self._check_observed_data_object(file_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            file_object.uuid, observable.id.split('--')[1],
            file_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self.assertEqual(pe_object.name, 'pe')
        self.assertEqual(pe_object.timestamp, observed_data.modified)
        self.assertEqual(section_object.name, 'pe-section')
        self.assertEqual(section_object.timestamp, observed_data.modified)
        self._check_file_and_pe_observable_object(
            file_object.attributes, pe_object.attributes,
            section_object.attributes, observable, pattern
        )
        if documented:
            self._populate_documentation(
                misp_object=[
                    json.loads(file_object.to_json()),
                    json.loads(pe_object.to_json()),
                    json.loads(section_object.to_json())
                ],
                observed_data=[observed_data, observable],
                name='File object with a Windows PE binary extension',
                summary='File object with a Windows PE binary extension'
            )

    def test_stix21_bundle_with_file_and_pe_observable_object(self):
        self._check_bundle_with_file_and_pe_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_file_and_pe_observable_object()
        )

    def test_stix21_bundle_with_file_and_pe_observable_object_extension_syntax(self):
        self._check_bundle_with_file_and_pe_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_file_and_pe_observable_object(),
            documented=True
        )

    def test_stix21_bundle_with_file_and_pe_observable_object_with_unmapped_hashes(self):
        # A hash name outside the vocabulary is valid STIX: the file and its
        # PE section keep it beside their other hashes
        bundle = TestInternalSTIX21Bundles.get_bundle_with_file_and_pe_observable_object_with_unmapped_hashes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        _, grouping, observed_data, observable, *_ = self._bundle_objects(bundle)
        file_object, pe_object, section = self._check_misp_event_features_from_grouping(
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
            observed_data.id, self.parser.warnings
        )
        self.assertEqual(dict(self.parser.errors), {})

    # The pe object and its sections the Nested Rooms fixture converts to,
    # file or not: each attribute with its `to_ids`
    _PE_NESTED_ROOMS_OBJECTS = (
        (
            'pe',
            {
                ('text', 'type', 'dll', True),
                ('hex', 'machine-type-hex', '014c', False),
                ('pdb', 'pdb', 'oui.pdb', True)
            }
        ),
        (
            'pe-section',
            {
                ('text', 'name', '.text', True),
                ('text', 'text', 'Section text', False),
                ('hex', 'virtual_address', '00001000', False)
            }
        ),
        ('pe-section', {('text', 'name', '.data', False)}),
        (
            'pe-section',
            {
                ('text', 'name', '.rsrc', False),
                ('text', 'characteristic', 'read', True),
                ('hex', 'offset', '00000400', False)
            }
        )
    )

    def _import_nested_room_objects(self, bundle) -> list:
        # Every MISP object of the event, in order, with its attributes and
        # their `to_ids`: a bundle carrying Nested Rooms reads with nothing
        # to report
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(self.parser.errors, {})
        self.assertEqual(self.parser.warnings, {})
        return [
            (
                misp_object.name,
                {
                    (attribute.type, attribute.object_relation,
                     str(attribute.value), attribute.to_ids)
                    for attribute in misp_object.attributes
                }
            )
            for misp_object in self.parser.misp_event.objects
        ]

    def test_stix21_bundle_with_pe_nested_rooms(self):
        # The pe object and each section take the values of their own room,
        # an empty room item reading as nothing and a name the extension
        # reserves for itself as no relation, and those the Merged Indicator
        # compares are the ones with `to_ids`
        self.assertEqual(
            self._import_nested_room_objects(
                TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_pe_nested_rooms()
            ),
            [
                ('file', {('filename', 'filename', 'oui.dll', True)}),
                *self._PE_NESTED_ROOMS_OBJECTS
            ]
        )

    def test_stix21_bundle_with_standalone_pe_nested_rooms(self):
        self.assertEqual(
            self._import_nested_room_objects(
                TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_standalone_pe_nested_rooms()
            ),
            list(self._PE_NESTED_ROOMS_OBJECTS)
        )

    def test_stix21_bundle_with_registry_key_value_nested_room(self):
        # A standalone registry value is a key holding it alone: the room of
        # that value holds its MISP values
        self.assertEqual(
            self._import_nested_room_objects(
                TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_registry_key_value_nested_room()
            ),
            [
                (
                    'registry-key-value',
                    {
                        ('text', 'name', 'RegistryName', False),
                        ('text', 'data', 'qwertyuiop', True),
                        ('text', 'data-type', 'REG_SZ', False),
                        ('text', 'data', 'Other data', False)
                    }
                )
            ]
        )

    def test_stix21_bundle_with_registry_values_nested_room(self):
        # Each registry value takes the values of the room item under its
        # position, the key those of the extension's top level
        self.assertEqual(
            self._import_nested_room_objects(
                TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_registry_values_nested_room()
            ),
            [
                (
                    'registry-key',
                    {
                        ('regkey', 'key', 'hkey_local_machine\\system\\bar\\foo', True),
                        ('datetime', 'last-modified', '2020-10-25 16:22:00+00:00', True),
                        ('text', 'hive', 'hklm', True)
                    }
                ),
                (
                    'registry-key-value',
                    {
                        ('text', 'name', 'Foo', True),
                        ('text', 'data', 'qwerty', True),
                        ('text', 'data-type', 'REG_SZ', True)
                    }
                ),
                (
                    'registry-key-value',
                    {
                        ('text', 'name', 'Bar', True),
                        ('text', 'data', '42', True),
                        ('text', 'data-type', 'REG_DWORD', True),
                        ('text', 'data', 'Other data', True)
                    }
                )
            ]
        )

    def _check_bundle_with_file_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._get_parsed_file_pattern(self._check_indicator_object(misp_object, indicator))
        self._check_file_indicator_object(misp_object.attributes, pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_file_indicator_object(self):
        self._check_bundle_with_file_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_file_indicator_object()
        )

    def test_stix21_bundle_with_file_indicator_object_extension_syntax(self):
        self._check_bundle_with_file_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_file_indicator_object(),
            documented=True
        )

    def _check_bundle_with_file_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, file_object, directory, artifact, indicator, relationship = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        file_ref = self._check_observed_data_object(misp_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            misp_object.uuid, file_object.id.split('--')[1],
            file_ref.split('--')[1], indicator.id.split('--')[1]
        )
        creation_time, modification_time = self._check_file_observable_object(
            misp_object.attributes,
            {
                file_object.id: file_object,
                directory.id: directory,
                artifact.id: artifact
            },
            pattern
        )
        self.assertEqual(creation_time, file_object.ctime)
        self.assertEqual(modification_time, file_object.mtime)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                observed_data=[observed_data, file_object, directory, artifact, indicator, relationship]
            )

    def test_stix21_bundle_with_file_observable_object(self):
        self._check_bundle_with_file_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_file_observable_object()
        )

    def test_stix21_bundle_with_file_observable_object_extension_syntax(self):
        self._check_bundle_with_file_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_file_observable_object(),
            documented=True
        )

    def _check_bundle_with_geolocation_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, location = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        city, countrycode, latitude, longitude, zipcode, region, address, altitude, country, accuracy = misp_object.attributes
        self.assertEqual(city.value, location.city)
        self.assertEqual(countrycode.value, location.country)
        self.assertEqual(latitude.value, location.latitude)
        self.assertEqual(longitude.value, location.longitude)
        self.assertEqual(zipcode.value, location.postal_code)
        self.assertEqual(region.value, location.region)
        self.assertEqual(address.value, location.street_address)
        self.assertEqual(
            altitude.value,
            self._custom_value(location, 'x_misp_altitude')
        )
        self.assertEqual(
            country.value,
            self._custom_value(location, 'x_misp_country')
        )
        self.assertEqual(accuracy.value, location.precision / 1000)
        self._check_object_attribute_uuid(accuracy, location.id)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), location=location
            )

    def test_stix21_bundle_with_geolocation_object(self):
        self._check_bundle_with_geolocation_object(
            TestInternalSTIX21Bundles.get_bundle_with_geolocation_object()
        )

    def test_stix21_bundle_with_geolocation_object_extension_syntax(self):
        self._check_bundle_with_geolocation_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_geolocation_object(),
            documented=True
        )

    def test_stix21_bundle_with_artifact_payload_indicator_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_artifact_payload_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_indicator_object(misp_object, indicator)
        self._check_artifact_payload_indicator_object(
            misp_object.attributes, indicator
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_artifact_payload_observable_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_artifact_payload_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, artifact, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_observed_data_object(misp_object, observed_data)
        self._check_artifact_payload_observable_object(
            misp_object.attributes, observed_data, artifact, indicator
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, artifact, indicator, relationship]
        )

    def test_stix21_bundle_with_artifact_url_indicator_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_artifact_url_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_indicator_object(misp_object, indicator)
        self._check_artifact_url_indicator_object(
            misp_object.attributes, indicator
        )

    def test_stix21_bundle_with_artifact_url_observable_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_artifact_url_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, artifact, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_observed_data_object(misp_object, observed_data)
        self._check_artifact_url_observable_object(
            misp_object.attributes, observed_data, artifact, indicator
        )

    def test_stix21_bundle_with_directory_indicator_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_directory_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_indicator_object(misp_object, indicator)
        self._check_directory_indicator_object(misp_object.attributes, indicator)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_directory_observable_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_directory_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, directory, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_observed_data_object(misp_object, observed_data)
        self._check_directory_observable_object(
            misp_object.attributes, observed_data, directory, indicator
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, directory, indicator, relationship]
        )

    def test_stix21_bundle_with_registry_key_value_indicator_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_registry_key_value_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_indicator_object(misp_object, indicator)
        self._check_registry_key_value_indicator_object(
            misp_object.attributes, indicator
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_registry_key_value_observable_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_registry_key_value_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, registry_key, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_observed_data_object(misp_object, observed_data)
        self._check_registry_key_value_observable_object(
            misp_object.attributes, observed_data, registry_key, indicator
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, registry_key, indicator, relationship]
        )

    def test_stix21_bundle_with_registry_value_carrying_the_misp_extension(self):
        # A registry value is a part of its key, with no extensions of its
        # own: the MISP property extension found there is no MISP value, and
        # the key reads as it does without it.
        attributes = self._import_object_attributes(
            TestInternalSTIX21Bundles.get_bundle_with_registry_key_observable_object()
        )
        self.assertEqual(
            self._import_object_attributes(
                TestInternalSTIX21Bundles.get_bundle_with_registry_value_carrying_the_misp_extension()
            ),
            attributes
        )
        self.assertEqual(self.parser.errors, {})
        self.assertEqual(self.parser.warnings, {})

    def _check_bundle_with_registry_key_with_values_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, registry_key, indicator, relationship = (
            self._bundle_objects(bundle)
        )
        registry, value1, value2 = (
            self._check_misp_event_features_from_grouping(event, grouping)
        )
        self._check_observed_data_object(registry, observed_data)
        self.assertEqual(registry.name, 'registry-key')
        key, modified, hive = registry.attributes
        self.assertTrue(all(attr.to_ids for attr in registry.attributes))
        self.assertEqual(key.object_relation, 'key')
        self.assertEqual(key.value, registry_key.key)
        self.assertEqual(modified.object_relation, 'last-modified')
        self.assertEqual(hive.object_relation, 'hive')
        self.assertEqual(hive.value, self._custom_value(registry_key, 'x_misp_hive'))
        self.assertEqual(value1.name, 'registry-key-value')
        value1_id = f'{observed_data.id} - values - 0'
        self.assertEqual(value1.uuid, uuid5(UUIDv4, value1_id))
        self._check_registry_key_value_fields(
            value1, registry_key['values'][0], value1_id, indicator
        )
        self.assertEqual(value2.name, 'registry-key-value')
        value2_id = f'{observed_data.id} - values - 1'
        self.assertEqual(value2.uuid, uuid5(UUIDv4, value2_id))
        self._check_registry_key_value_fields(
            value2, registry_key['values'][1], value2_id, indicator
        )
        self.assertEqual(len(registry.references), 2)
        reference1, reference2 = registry.references
        self._assert_multiple_equal(
            reference1.relationship_type, reference2.relationship_type,
            'contains'
        )
        self.assertEqual(reference1.referenced_uuid, value1.uuid)
        self.assertEqual(reference2.referenced_uuid, value2.uuid)
        if documented:
            self._populate_documentation(
                misp_object=[
                    json.loads(registry.to_json()),
                    json.loads(value1.to_json()),
                    json.loads(value2.to_json())
                ],
                observed_data=[observed_data, registry_key, indicator, relationship],
                name='registry-key with references to registry-key-value(s)',
                summary='Registry Key Object referencing multiple '
                        'Registry Key Value Objects'
            )

    def test_stix21_bundle_with_registry_key_with_values_observable_object(self):
        self._check_bundle_with_registry_key_with_values_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_registry_key_with_values_observable_object()
        )

    def test_stix21_bundle_with_registry_key_with_values_observable_object_extension_syntax(self):
        self._check_bundle_with_registry_key_with_values_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_registry_key_with_values_observable_object(),
            documented=True
        )

    def _check_bundle_with_registry_key_with_values_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        registry, value1, value2 = (
            self._check_misp_event_features_from_grouping(event, grouping)
        )
        self._check_indicator_object(registry, indicator)
        self.assertEqual(registry.name, 'registry-key')
        self.assertTrue(all(attr.to_ids for attr in registry.attributes))
        key, modified, hive = registry.attributes
        self.assertEqual(key.object_relation, 'key')
        self.assertEqual(modified.object_relation, 'last-modified')
        self.assertEqual(hive.object_relation, 'hive')
        self.assertEqual(hive.value, 'hklm')
        self.assertEqual(value1.name, 'registry-key-value')
        value1_id = f'{indicator.id} - values - 0'
        self.assertEqual(value1.uuid, uuid5(UUIDv4, value1_id))
        self._check_registry_key_value_indicator_fields(
            value1, ('qwerty', 'REG_SZ', 'Foo'), value1_id
        )
        self.assertEqual(value2.name, 'registry-key-value')
        value2_id = f'{indicator.id} - values - 1'
        self.assertEqual(value2.uuid, uuid5(UUIDv4, value2_id))
        self._check_registry_key_value_indicator_fields(
            value2, ('42', 'REG_DWORD', 'Bar'), value2_id
        )
        self.assertEqual(len(registry.references), 2)
        reference1, reference2 = registry.references
        self._assert_multiple_equal(
            reference1.relationship_type, reference2.relationship_type,
            'contains'
        )
        self.assertEqual(reference1.referenced_uuid, value1.uuid)
        self.assertEqual(reference2.referenced_uuid, value2.uuid)
        if documented:
            self._populate_documentation(
                misp_object=[
                    json.loads(registry.to_json()),
                    json.loads(value1.to_json()),
                    json.loads(value2.to_json())
                ],
                indicator=indicator,
                name='registry-key with references to registry-key-value(s)',
                summary='Registry Key Object referencing multiple '
                        'Registry Key Value Objects'
            )

    def test_stix21_bundle_with_registry_key_with_values_indicator_object(self):
        self._check_bundle_with_registry_key_with_values_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_registry_key_with_values_indicator_object()
        )

    def test_stix21_bundle_with_registry_key_with_values_indicator_object_extension_syntax(self):
        self._check_bundle_with_registry_key_with_values_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_registry_key_with_values_indicator_object(),
            documented=True
        )

    def _check_bundle_with_hashlookup_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_indicator_object(misp_object, indicator)
        self._check_hashlookup_indicator_object(misp_object.attributes, indicator)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_hashlookup_indicator_object(self):
        self._check_bundle_with_hashlookup_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_hashlookup_indicator_object()
        )

    def test_stix21_bundle_with_hashlookup_indicator_object_extension_syntax(self):
        self._check_bundle_with_hashlookup_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_hashlookup_indicator_object(),
            documented=True
        )

    def _check_bundle_with_hashlookup_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, file_object, indicator, relationship = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_observed_data_object(misp_object, observed_data)
        self._check_hashlookup_observable_object(
            misp_object.attributes, observed_data, file_object, indicator
        )
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                observed_data=[observed_data, file_object, indicator, relationship]
            )

    def test_stix21_bundle_with_hashlookup_observable_object(self):
        self._check_bundle_with_hashlookup_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_hashlookup_observable_object()
        )

    def test_stix21_bundle_with_hashlookup_observable_object_extension_syntax(self):
        self._check_bundle_with_hashlookup_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_hashlookup_observable_object(),
            documented=True
        )

    def test_stix21_bundle_with_legacy_hashlookup_property_names(self):
        # Bundles exported before the custom property name fold
        # carry `x_misp_KnownMalicious`-style names; the import mapping keeps
        # reading them into the same attributes as the folded spelling.
        for getter in ('indicator', 'observable'):
            attributes = self._import_object_attributes(
                getattr(
                    TestInternalSTIX21Bundles,
                    f'get_bundle_with_hashlookup_{getter}_object'
                )()
            )
            legacy_attributes = self._import_object_attributes(
                getattr(
                    TestInternalSTIX21Bundles,
                    f'get_bundle_with_legacy_hashlookup_{getter}_object'
                )()
            )
            self.assertEqual(legacy_attributes, attributes)

    def test_stix21_non_conforming_object_relations_round_trip(self):
        # CamelCase relations export as folded custom property names
        # (`KnownMalicious` -> `x_misp_knownmalicious`); the import mappings
        # restore the MISP spelling, on the observable and the pattern path.
        from misp_stix_converter import MISPtoSTIX21Parser
        from .test_events import (
            get_event_with_hashlookup_object, get_event_with_ip_port_object,
            get_event_with_organization_object
        )
        for to_ids in (False, True):
            event = get_event_with_hashlookup_object()
            misp_object = event['Event']['Object'][0]
            for attribute in misp_object['Attribute']:
                attribute['to_ids'] = to_ids
            expected = {
                (attribute['type'], attribute['object_relation'], attribute['value'])
                for attribute in misp_object['Attribute']
            }
            export_parser = MISPtoSTIX21Parser()
            export_parser.parse_misp_event(event['Event'])
            self.assertEqual(
                self._import_object_attributes(export_parser.bundle), expected
            )
        ip_port = get_event_with_ip_port_object()
        ip_port['Event']['Object'][0]['Attribute'].append(
            {
                'uuid': '5d9c1f2e-3a4b-4c5d-8e6f-7a8b9c0d1e2f',
                'type': 'AS', 'object_relation': 'AS', 'value': '3215'
            }
        )
        organization = get_event_with_organization_object()
        organization['Event']['Object'][0]['Attribute'].append(
            {
                'uuid': '0a1b2c3d-4e5f-4a6b-9c7d-8e9f0a1b2c3d',
                'type': 'text', 'object_relation': 'VAT', 'value': 'LU12345678'
            }
        )
        for event, attribute in (
                (ip_port, ('AS', 'AS', '3215')),
                (organization, ('text', 'VAT', 'LU12345678'))):
            export_parser = MISPtoSTIX21Parser()
            export_parser.parse_misp_event(event['Event'])
            self.assertIn(
                attribute, self._import_object_attributes(export_parser.bundle)
            )

    def test_stix21_object_relations_restored_from_the_template(self):
        # The template restores what the static tables never listed or got
        # wrong: ip-port `ptr-record` was dropped in silence, employee
        # `business-unit` read back as `business_unit`, and person
        # `passport-creation` carried a table type that is not a MISP type,
        # which lost the whole object - on the observable and pattern paths,
        # the email pattern one included, where an unlisted segment used to
        # raise and lose the whole object.
        # STIX 2.1 only: an annotation exports to a Note whose
        # `modification-date` the table misspelt (`x_misp_modification_data`)
        # and thereby dropped; STIX 2.0 carries the annotation as a custom
        # object whose relations never fold.
        from misp_stix_converter import MISPtoSTIX21Parser
        from .test_events import (
            get_event_with_annotation_object, get_event_with_email_object,
            get_event_with_employee_object, get_event_with_ip_port_object,
            get_event_with_person_object)
        ptr_record = {
            'uuid': '7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f', 'type': 'domain',
            'object_relation': 'ptr-record', 'value': 'mail.circl.lu'
        }
        header = {
            'uuid': 'c26d7e8f-9a0b-4c1d-9e2f-4f5a6b7c8d9e',
            'type': 'email-header', 'object_relation': 'header',
            'value': 'Received: from mail.circl.lu'
        }
        for to_ids, pattern_path in ((False, False), (True, False), (True, True)):
            event = get_event_with_ip_port_object()
            event['Event']['Object'][0]['Attribute'].append(dict(ptr_record))
            self.assertIn(
                ('domain', 'ptr-record', 'mail.circl.lu'),
                self._round_trip_object_attributes(
                    MISPtoSTIX21Parser(), event,
                    to_ids=to_ids, pattern_path=pattern_path
                )
            )
            event = get_event_with_email_object()
            event['Event']['Object'][0]['Attribute'].append(dict(header))
            self.assertIn(
                ('email-header', 'header', 'Received: from mail.circl.lu'),
                self._round_trip_object_attributes(
                    MISPtoSTIX21Parser(), event,
                    to_ids=to_ids, pattern_path=pattern_path
                )
            )
        employee = get_event_with_employee_object()
        employee['Event']['Object'][0]['Attribute'].append(
            {
                'uuid': '8d2e3f4a-5b6c-4d7e-9f8a-0b1c2d3e4f5a',
                'type': 'target-org', 'object_relation': 'business-unit',
                'value': 'Research'
            }
        )
        self.assertIn(
            ('target-org', 'business-unit', 'Research'),
            self._round_trip_object_attributes(MISPtoSTIX21Parser(), employee)
        )
        person = get_event_with_person_object()
        person['Event']['Object'][0]['Attribute'].append(
            {
                'uuid': '9e3f4a5b-6c7d-4e8f-8a9b-1c2d3e4f5a6b',
                'type': 'datetime', 'object_relation': 'passport-creation',
                'value': '2020-10-25T16:22:00'
            }
        )
        attributes = self._round_trip_object_attributes(
            MISPtoSTIX21Parser(), person
        )
        self.assertIn(
            ('datetime', 'passport-creation'),
            {attribute[:2] for attribute in attributes}
        )
        self.assertEqual(dict(self.parser.errors), {})
        annotation = get_event_with_annotation_object()
        annotation['Event']['Object'][0]['Attribute'].append(
            {
                'uuid': 'b15c6d7e-8f9a-4b0c-8d1e-3e4f5a6b7c8d',
                'type': 'datetime', 'object_relation': 'modification-date',
                'value': '2020-10-25T16:22:00'
            }
        )
        attributes = self._round_trip_object_attributes(
            MISPtoSTIX21Parser(), annotation, name='annotation'
        )
        self.assertIn(
            ('datetime', 'modification-date'),
            {attribute[:2] for attribute in attributes}
        )

    def test_stix21_empty_event_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._round_trip_empty_event(MISPtoSTIX21Parser)

    def test_stix21_escaped_pattern_values_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._round_trip_escaped_pattern_values(MISPtoSTIX21Parser)

    def test_stix21_non_pattern_values_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._round_trip_non_pattern_values(MISPtoSTIX21Parser)

    def test_stix21_custom_attribute_values_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._round_trip_custom_attribute_values(MISPtoSTIX21Parser)

    def test_stix21_non_canonical_numbers_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._round_trip_non_canonical_numbers(MISPtoSTIX21Parser)

    def test_stix21_netflow_icmp_type_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._round_trip_netflow_icmp_type(MISPtoSTIX21Parser)

    def test_stix21_stix2_pattern_object_round_trip(self):
        # The STIX 2.1 export gives every Indicator a pattern version, 2.1
        # when the MISP record states none
        from misp_stix_converter import MISPtoSTIX21Parser
        self._round_trip_stix2_pattern_object(MISPtoSTIX21Parser, '2.1')

    def test_stix21_pe_from_pattern_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._round_trip_pe_from_pattern(MISPtoSTIX21Parser)

    def test_stix21_repeated_single_value_relations_round_trip(self):
        from misp_stix_converter import MISPtoSTIX21Parser
        self._round_trip_repeated_single_value_relations(MISPtoSTIX21Parser)

    def test_stix21_non_canonical_pids_derived_uuids(self):
        # A non canonical parent or child pid has no process of its own: its
        # uuid is derived from the observed data, as every process
        # attribute's is
        from misp_stix_converter import MISPtoSTIX21Parser
        from .test_events import get_event_with_process_object
        event = get_event_with_process_object()
        misp_object = event['Event']['Object'][0]
        for attribute in misp_object['Attribute']:
            if attribute['object_relation'] in ('parent-pid', 'child-pid'):
                attribute['value'] = '+5'
        self._round_trip_object_attributes(MISPtoSTIX21Parser(), event)
        process, = self.parser.misp_event.objects
        for attribute in process.attributes:
            if attribute.object_relation in ('parent-pid', 'child-pid'):
                self._check_object_attribute_uuid(
                    attribute, f"observed-data--{misp_object['uuid']}"
                )

    def test_stix21_unknown_custom_property_yields_an_attribute_and_a_warning(self):
        # A property neither the template nor the tables know keeps its value
        # as a text attribute under the folded relation, and the loss of
        # spelling and type is reported naming the object and the property,
        # instead of being dropped in silence - on both paths.
        from misp_stix_converter import MISPtoSTIX21Parser
        from .test_events import get_event_with_hashlookup_object
        unknown = {
            'uuid': 'a04b5c6d-7e8f-4a9b-9c0d-2d3e4f5a6b7c', 'type': 'text',
            'object_relation': 'Totally-Unknown', 'value': 'nobody knows'
        }
        for to_ids, pattern_path in ((False, False), (True, False), (True, True)):
            event = get_event_with_hashlookup_object()
            event['Event']['Object'][0]['Attribute'].append(dict(unknown))
            attributes = self._round_trip_object_attributes(
                MISPtoSTIX21Parser(), event,
                to_ids=to_ids, pattern_path=pattern_path
            )
            self.assertIn(('text', 'totally_unknown', 'nobody knows'), attributes)
            # The message names the property as the bundle spells it: in the
            # MISP property extension, of the observable as in the pattern
            self._check_unknown_custom_property_warning(
                'hashlookup',
                f"extensions.'{MISP_PROPERTY_EXTENSION_ID}'.totally_unknown",
                'totally_unknown', self.parser.warnings
            )

    def test_stix21_bundle_with_http_request_indicator_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_http_request_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_http_request_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def _check_bundle_with_http_request_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, observed_data, network_traffic, address1, address2,
         domain_name, indicator, relationship) = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        object_ref = self._check_observed_data_object(misp_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            misp_object.uuid, network_traffic.id.split('--')[1],
            object_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self._check_http_request_observable_object(
            misp_object.attributes,
            {
                network_traffic.id: network_traffic,
                address1.id: address1,
                address2.id: address2,
                domain_name.id: domain_name
            },
            pattern
        )
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                observed_data=[
                    observed_data, network_traffic, address1, address2,
                    domain_name, indicator, relationship
                ]
            )

    def test_stix21_bundle_with_http_request_observable_object(self):
        self._check_bundle_with_http_request_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_http_request_observable_object()
        )

    def test_stix21_bundle_with_http_request_observable_object_extension_syntax(self):
        self._check_bundle_with_http_request_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_http_request_observable_object(),
            documented=True
        )

    def test_stix21_bundle_with_identity_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_identity_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, identity = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        roles = self._check_identity_object(misp_object, identity)
        self.assertEqual(roles.object_relation, 'roles')
        self.assertEqual(roles.value, identity.roles[0])
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), identity=identity
        )

    def _check_bundle_with_image_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_image_indicator_object(misp_object.attributes, pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_image_indicator_object(self):
        self._check_bundle_with_image_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_image_indicator_object()
        )

    def test_stix21_bundle_with_image_indicator_object_extension_syntax(self):
        self._check_bundle_with_image_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_image_indicator_object(),
            documented=True
        )

    def _check_bundle_with_image_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, file_object, artifact, indicator, relationship = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        file_ref = self._check_observed_data_object(misp_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            misp_object.uuid, file_object.id.split('--')[1],
            file_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self._check_image_observable_object(
            misp_object.attributes,
            {
                file_object.id: file_object,
                artifact.id: artifact
            },
            pattern
        )
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                observed_data=[observed_data, file_object, artifact, indicator, relationship]
            )

    def test_stix21_bundle_with_image_observable_object(self):
        self._check_bundle_with_image_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_image_observable_object()
        )

    def test_stix21_bundle_with_image_observable_object_extension_syntax(self):
        self._check_bundle_with_image_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_image_observable_object(),
            documented=True
        )

    def test_stix21_bundle_with_intrusion_set_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_intrusion_set_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, intrusion_set = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_intrusion_set_object(misp_object, intrusion_set)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            intrusion_set=intrusion_set
        )

    def test_stix21_bundle_with_ip_port_indicator_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_ip_port_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_ip_port_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def _check_bundle_with_ip_port_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, network_traffic, address, indicator, relationship = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        network_ref = self._check_observed_data_object(misp_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            misp_object.uuid, network_traffic.id.split('--')[1],
            network_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self._check_ip_port_observable_object(
            misp_object.attributes,
            {
                network_traffic.id: network_traffic,
                address.id: address
            },
            pattern
        )
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                observed_data=[observed_data, network_traffic, address, indicator, relationship]
            )

    def test_stix21_bundle_with_ip_port_observable_object(self):
        self._check_bundle_with_ip_port_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_ip_port_observable_object()
        )

    def test_stix21_bundle_with_ip_port_observable_object_extension_syntax(self):
        self._check_bundle_with_ip_port_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_ip_port_observable_object(),
            documented=True
        )

    def _check_bundle_with_legal_entity_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, identity = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_legal_entity_object(misp_object, identity)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), identity=identity
            )

    def test_stix21_bundle_with_legal_entity_object(self):
        self._check_bundle_with_legal_entity_object(
            TestInternalSTIX21Bundles.get_bundle_with_legal_entity_object()
        )

    def test_stix21_bundle_with_legal_entity_object_extension_syntax(self):
        self._check_bundle_with_legal_entity_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_legal_entity_object(),
            documented=True
        )

    def _check_bundle_with_lnk_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        atime, ctime,  mtime, name, dir_ref, MD5, SHA1, SHA256, payload_bin, x_misp_filename, content_md5, _, _, _, size = self._check_indicator_object(misp_object, indicator)[1:-1].split(' AND ')
        access_time, creation_time,  modification_time, filename, path, md5, sha1, sha256, size_in_bytes, malware_sample = misp_object.attributes
        self._check_lnk_indicator_object(
            (
                filename, path, md5, sha1, sha256, size_in_bytes, creation_time,
                modification_time, access_time, malware_sample
            ),
            (
                atime, ctime,  mtime, name, dir_ref, MD5, SHA1, SHA256, payload_bin,
                x_misp_filename, content_md5, size
            )
        )
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_lnk_indicator_object(self):
        self._check_bundle_with_lnk_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_lnk_indicator_object()
        )

    def test_stix21_bundle_with_lnk_indicator_object_extension_syntax(self):
        self._check_bundle_with_lnk_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_lnk_indicator_object(),
            documented=True
        )

    def _check_bundle_with_lnk_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, file_object, directory, artifact, indicator, relationship = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        file_ref = self._check_observed_data_object(misp_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            misp_object.uuid, file_object.id.split('--')[1],
            file_ref.split('--')[1], indicator.id.split('--')[1]
        )
        atime, ctime, mtime = self._check_lnk_observable_object(
            misp_object.attributes,
            {
                file_object.id: file_object,
                directory.id: directory,
                artifact.id: artifact
            },
            pattern
        )
        self.assertEqual(atime.type, 'datetime')
        self.assertEqual(atime.object_relation, 'lnk-access-time')
        self.assertEqual(atime.value, file_object.atime)
        self.assertEqual(ctime.type, 'datetime')
        self.assertEqual(ctime.object_relation, 'lnk-creation-time')
        self.assertEqual(ctime.value, file_object.ctime)
        self.assertEqual(mtime.type, 'datetime')
        self.assertEqual(mtime.object_relation, 'lnk-modification-time')
        self.assertEqual(mtime.value, file_object.mtime)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                observed_data=[observed_data, file_object, directory, artifact, indicator, relationship]
            )

    def test_stix21_bundle_with_lnk_observable_object(self):
        self._check_bundle_with_lnk_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_lnk_observable_object()
        )

    def test_stix21_bundle_with_lnk_observable_object_extension_syntax(self):
        self._check_bundle_with_lnk_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_lnk_observable_object(),
            documented=True
        )

    def _check_bundle_with_mutex_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_mutex_indicator_object(misp_object.attributes, pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_mutex_indicator_object(self):
        self._check_bundle_with_mutex_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_mutex_indicator_object()
        )

    def test_stix21_bundle_with_mutex_indicator_object_extension_syntax(self):
        self._check_bundle_with_mutex_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_mutex_indicator_object(),
            documented=True
        )

    def _check_bundle_with_mutex_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, mutex, indicator, relationship = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        mutex_ref = self._check_observed_data_object(misp_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            misp_object.uuid, mutex.id.split('--')[1],
            mutex_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self._check_mutex_observable_object(misp_object.attributes, mutex, pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                observed_data=[observed_data, mutex, indicator, relationship]
            )

    def test_stix21_bundle_with_mutex_observable_object(self):
        self._check_bundle_with_mutex_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_mutex_observable_object()
        )

    def test_stix21_bundle_with_mutex_observable_object_extension_syntax(self):
        self._check_bundle_with_mutex_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_mutex_observable_object(),
            documented=True
        )

    def test_stix21_bundle_with_netflow_indicator_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_netflow_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_netflow_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix21_bundle_with_netflow_observable_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_netflow_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, observed_data, network_traffic, address1, as1,
         address2, as2, indicator, relationship) = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        network_traffic_ref = self._check_observed_data_object(misp_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            misp_object.uuid, network_traffic.id.split('--')[1],
            network_traffic_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self._check_netflow_observable_object(
            misp_object.attributes,
            {
                network_traffic.id: network_traffic,
                address1.id: address1,
                as1.id: as1,
                address2.id: address2,
                as2.id: as2
            },
            pattern
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), observed_data=[
                observed_data, network_traffic, address1, as1,
                address2, as2, indicator, relationship
            ]
        )

    def test_stix21_bundle_with_network_connection_indicator_object(self):
        bundle = TestInternalSTIX21Bundles.get_bundle_with_network_connection_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_network_connection_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def _check_bundle_with_network_connection_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, observed_data, network_traffic, address1, address2,
         indicator, relationship) = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_observed_data_object(misp_object, observed_data)
        pattern = self._get_compiled_pattern(indicator)
        self._check_network_connection_observable_object(
            misp_object.attributes,
            {
                network_traffic.id: network_traffic,
                address1.id: address1,
                address2.id: address2
            },
            pattern
        )
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), observed_data=[
                    observed_data, network_traffic, address1, address2,
                    indicator, relationship
                ]
            )

    def test_stix21_bundle_with_network_connection_observable_object(self):
        self._check_bundle_with_network_connection_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_network_connection_observable_object()
        )

    def test_stix21_bundle_with_network_connection_observable_object_extension_syntax(self):
        self._check_bundle_with_network_connection_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_network_connection_observable_object(),
            documented=True
        )

    def test_stix21_bundle_with_network_socket_observable_object_without_extension(self):
        # A `network-traffic` SCO labelled `network-socket` but missing the
        # `socket-ext` extension must not abort the whole bundle conversion.
        bundle = TestInternalSTIX21Bundles.get_bundle_with_network_socket_observable_object_without_extension()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(dict(self.parser.errors), {})
        event = self.parser.misp_event
        _, grouping, observed_data, network_traffic, address1, address2 = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_observed_data_object(misp_object, observed_data)
        port_src, port_dst, ip_src, ip_dst, protocol = misp_object.attributes
        self.assertEqual(port_src.object_relation, 'src-port')
        self.assertEqual(port_src.value, network_traffic.src_port)
        self.assertEqual(port_dst.object_relation, 'dst-port')
        self.assertEqual(port_dst.value, network_traffic.dst_port)
        self.assertEqual(ip_src.object_relation, 'ip-src')
        self.assertEqual(ip_src.value, address1.value)
        self.assertEqual(ip_dst.object_relation, 'ip-dst')
        self.assertEqual(ip_dst.value, address2.value)
        self.assertEqual(protocol.object_relation, 'protocol')
        self.assertEqual(protocol.value, network_traffic.protocols[0].upper())

    def _check_bundle_with_network_socket_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        _, src_ref, _, dst_ref, _, *patterns = pattern[1:-1].split(' AND ')
        self._check_network_socket_indicator_object(
            misp_object.attributes, (src_ref, dst_ref, *patterns), indicator.id
        )
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_network_socket_indicator_object(self):
        self._check_bundle_with_network_socket_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_network_socket_indicator_object()
        )

    def test_stix21_bundle_with_network_socket_indicator_object_extension_syntax(self):
        self._check_bundle_with_network_socket_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_network_socket_indicator_object(),
            documented=True
        )

    def _check_bundle_with_network_socket_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, observed_data, network_traffic, address1, address2,
         indicator, relationship) = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_observed_data_object(misp_object, observed_data)
        pattern = self._get_compiled_pattern(indicator)
        port_src, port_dst, domain_family, *attributes = misp_object.attributes
        self._check_network_socket_observable_object(
            (port_src, port_dst, *attributes),
            {
                network_traffic.id: network_traffic,
                address1.id: address1,
                address2.id: address2
            },
            pattern
        )
        self.assertEqual(domain_family.type, 'text')
        self.assertEqual(domain_family.object_relation, 'domain-family')
        self.assertEqual(
            domain_family.value, self._custom_value(network_traffic, 'x_misp_domain_family')
        )
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), observed_data=[
                    observed_data, network_traffic, address1, address2,
                    indicator, relationship
                ]
            )

    def test_stix21_bundle_with_network_socket_observable_object(self):
        self._check_bundle_with_network_socket_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_network_socket_observable_object()
        )

    def test_stix21_bundle_with_network_socket_observable_object_extension_syntax(self):
        self._check_bundle_with_network_socket_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_network_socket_observable_object(),
            documented=True
        )

    def test_stix21_bundle_with_network_socket_observable_object_without_address_family_extension_syntax(self):
        bundle = TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_network_socket_observable_object_without_address_family()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(dict(self.parser.errors), {})
        event = self.parser.misp_event
        (_, grouping, observed_data, network_traffic, address1, address2,
         indicator, _) = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_observed_data_object(misp_object, observed_data)
        self._check_network_socket_observable_object_without_address_family(
            misp_object.attributes,
            {
                network_traffic.id: network_traffic,
                address1.id: address1,
                address2.id: address2
            },
            self._get_compiled_pattern(indicator)
        )

    def _check_bundle_with_news_agency_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, identity = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_news_agency_object(misp_object, identity)
        if documented:
            self._populate_documentation(
                misp_object = json.loads(misp_object.to_json()),
                identity = identity
            )

    def test_stix21_bundle_with_news_agency_object(self):
        self._check_bundle_with_news_agency_object(
            TestInternalSTIX21Bundles.get_bundle_with_news_agency_object()
        )

    def test_stix21_bundle_with_news_agency_object_extension_syntax(self):
        self._check_bundle_with_news_agency_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_news_agency_object(),
            documented=True
        )

    def _check_bundle_with_object_references(self, bundle):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, *_ = self._bundle_objects(bundle)
        attack_pattern, autonomous_system, btc, course_of_action, ip_port, vulnerability = self._check_misp_event_features_from_grouping(event, grouping)
        attack_pattern_references = attack_pattern.references
        self.assertEqual(len(attack_pattern_references), 1)
        self.assertEqual(attack_pattern_references[0].referenced_uuid, ip_port.uuid)
        self.assertEqual(attack_pattern_references[0].relationship_type, 'threatens')
        autonomous_system_references = autonomous_system.references
        self.assertEqual(len(autonomous_system_references), 1)
        self.assertEqual(autonomous_system_references[0].referenced_uuid, ip_port.uuid)
        self.assertEqual(autonomous_system_references[0].relationship_type, 'includes')
        btc_references = btc.references
        self.assertEqual(len(btc_references), 1)
        self.assertEqual(btc_references[0].referenced_uuid, ip_port.uuid)
        self.assertEqual(btc_references[0].relationship_type, 'connected-to')
        course_of_action_references = course_of_action.references
        self.assertEqual(len(course_of_action_references), 1)
        self.assertEqual(course_of_action_references[0].referenced_uuid, vulnerability.uuid)
        self.assertEqual(course_of_action_references[0].relationship_type, 'protects-against')
        ip_port_references = ip_port.references
        self.assertEqual(len(ip_port_references), 1)
        self.assertEqual(ip_port_references[0].referenced_uuid, course_of_action.uuid)
        self.assertEqual(ip_port_references[0].relationship_type, 'protected-with')
        vulnerability_references = vulnerability.references
        self.assertEqual(len(vulnerability_references), 1)
        self.assertEqual(vulnerability_references[0].referenced_uuid, ip_port.uuid)
        self.assertEqual(vulnerability_references[0].relationship_type, 'affects')

    def test_stix21_bundle_with_object_references(self):
        self._check_bundle_with_object_references(
            TestInternalSTIX21Bundles.get_bundle_with_object_references()
        )

    def test_stix21_bundle_with_object_references_extension_syntax(self):
        self._check_bundle_with_object_references(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_object_references()
        )

    def _check_bundle_with_organization_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, identity = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        role = self._check_organization_object(misp_object, identity)
        self.assertEqual(identity.roles, [role.value])
        if documented:
            self._populate_documentation(
                misp_object = json.loads(misp_object.to_json()),
                identity = identity
            )

    def test_stix21_bundle_with_organization_object(self):
        self._check_bundle_with_organization_object(
            TestInternalSTIX21Bundles.get_bundle_with_organization_object()
        )

    def test_stix21_bundle_with_organization_object_extension_syntax(self):
        self._check_bundle_with_organization_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_organization_object(),
            documented=True
        )

    def _check_bundle_with_patterning_language_objects(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, crs_indicator, nova_indicator, sigma_indicator,
         suricata_indicator, wazuh_indicator, yara_indicator) = self._bundle_objects(bundle)
        crs, nova, sigma, suricata, wazuh, yara = self._check_misp_event_features_from_grouping(
            event, grouping
        )
        self.assertEqual(crs.name, 'owasp-crs-rule')
        self.assertEqual(crs.uuid, crs_indicator.id.split('--')[1])
        self._assert_multiple_equal(
            crs.timestamp, crs_indicator.created, crs_indicator.modified
        )
        rule, rule_id = crs.attributes
        self.assertEqual(rule.value, crs_indicator.pattern)
        self.assertEqual(rule.object_relation, 'raw-rule')
        self.assertEqual(rule_id.value, crs_indicator.name)
        self.assertEqual(rule_id.object_relation, 'rule-id')
        if documented:
            self._populate_documentation(
                misp_object = json.loads(crs.to_json()),
                indicator = crs_indicator
            )
        self.assertEqual(nova.name, 'nova-rule')
        self.assertEqual(nova.uuid, nova_indicator.id.split('--')[1])
        self._assert_multiple_equal(
            nova.timestamp,
            nova_indicator.created,
            nova_indicator.modified
        )
        rule, rule_name = nova.attributes
        self.assertEqual(rule.value, nova_indicator.pattern)
        self.assertEqual(rule.object_relation, 'raw-rule')
        self.assertEqual(rule_name.value, nova_indicator.name)
        self.assertEqual(rule_name.object_relation, 'rule-name')
        if documented:
            self._populate_documentation(
                misp_object = json.loads(nova.to_json()),
                indicator = nova_indicator
            )
        self.assertEqual(sigma.name, sigma_indicator.pattern_type)
        self.assertEqual(sigma.uuid, sigma_indicator.id.split('--')[1])
        self._assert_multiple_equal(
            sigma.timestamp,
            sigma_indicator.created,
            sigma_indicator.modified
        )
        self._check_object_labels(sigma, sigma_indicator.labels)
        pattern, comment, name, context, reference = sigma.attributes
        self.assertEqual(pattern.value, sigma_indicator.pattern)
        self.assertEqual(pattern.type, sigma_indicator.pattern_type)
        self.assertEqual(comment.value, sigma_indicator.description)
        self.assertEqual(name.value, sigma_indicator.name)
        self.assertEqual(
            context.value,
            self._custom_value(sigma_indicator, 'x_misp_context')
        )
        self.assertEqual(reference.value, sigma_indicator.external_references[0].url)
        if documented:
            self._populate_documentation(
                misp_object = json.loads(sigma.to_json()),
                indicator = sigma_indicator
            )
        self.assertEqual(suricata.name, 'suricata')
        self.assertEqual(suricata.uuid, suricata_indicator.id.split('--')[1])
        self._assert_multiple_equal(
            suricata.timestamp,
            suricata_indicator.created,
            suricata_indicator.modified
        )
        self._check_object_labels(suricata, suricata_indicator.labels)
        pattern, comment, version, ref = suricata.attributes
        self.assertEqual(pattern.value, suricata_indicator.pattern)
        self.assertEqual(pattern.type, suricata_indicator.pattern_type)
        self.assertEqual(comment.value, suricata_indicator.description)
        self.assertEqual(version.value, suricata_indicator.pattern_version)
        self.assertEqual(ref.value, suricata_indicator.external_references[0].url)
        if documented:
            self._populate_documentation(
                misp_object = json.loads(suricata.to_json()),
                indicator = suricata_indicator
            )
        self.assertEqual(wazuh.name, 'wazuh-rule')
        self.assertEqual(wazuh.uuid, wazuh_indicator.id.split('--')[1])
        self._assert_multiple_equal(
            wazuh.timestamp,
            wazuh_indicator.created,
            wazuh_indicator.modified
        )
        rule, rule_id = wazuh.attributes
        self.assertEqual(rule.value, wazuh_indicator.pattern)
        self.assertEqual(rule.object_relation, 'wazuh-rule')
        self.assertEqual(rule_id.value, wazuh_indicator.name)
        self.assertEqual(rule_id.object_relation, 'rule-id')
        if documented:
            self._populate_documentation(
                misp_object = json.loads(wazuh.to_json()),
                indicator = wazuh_indicator
            )
        self.assertEqual(yara.name, yara_indicator.pattern_type)
        self.assertEqual(yara.uuid, yara_indicator.id.split('--')[1])
        self._assert_multiple_equal(
            yara.timestamp,
            yara_indicator.created,
            yara_indicator.modified
        )
        self._check_object_labels(yara, yara_indicator.labels)
        pattern, comment, name, version = yara.attributes
        self.assertEqual(pattern.value, yara_indicator.pattern)
        self.assertEqual(pattern.type, yara_indicator.pattern_type)
        self.assertEqual(comment.value, yara_indicator.description)
        self.assertEqual(name.value, yara_indicator.name)
        self.assertEqual(version.value, yara_indicator.pattern_version)
        if documented:
            self._populate_documentation(
                misp_object = json.loads(yara.to_json()),
                indicator = yara_indicator
            )

    def test_stix21_bundle_with_patterning_language_objects(self):
        self._check_bundle_with_patterning_language_objects(
            TestInternalSTIX21Bundles.get_bundle_with_patterning_language_objects()
        )

    def test_stix21_bundle_with_patterning_language_objects_extension_syntax(self):
        self._check_bundle_with_patterning_language_objects(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_patterning_language_objects(),
            documented=True
        )

    def _check_bundle_with_person_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, identity = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        role = self._check_person_object(misp_object, identity)
        self.assertEqual(role.object_relation, 'role')
        self.assertEqual(role.value, identity.roles[0])
        if documented:
            self._populate_documentation(
                misp_object = json.loads(misp_object.to_json()),
                identity = identity
            )

    def test_stix21_bundle_with_person_object(self):
        self._check_bundle_with_person_object(
            TestInternalSTIX21Bundles.get_bundle_with_person_object()
        )

    def test_stix21_bundle_with_person_object_extension_syntax(self):
        self._check_bundle_with_person_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_person_object(),
            documented=True
        )

    def _check_bundle_with_process_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        pid, image, parent_command_line, parent_image, parent_pid, parent_name, child_pid, hidden, name, port = misp_object.attributes
        _pid, _image, _parent_command_line, _parent_image, _parent_pid, _parent_name, _child_pid, is_hidden, _name, _port = pattern[1:-1].split(' AND ')
        self._check_process_indicator_object(
            (
                name, pid, image, parent_command_line, parent_image, parent_pid,
                parent_name, child_pid, hidden, port
            ),
            (
                _name, _pid, _image, _parent_command_line, _parent_image, _parent_pid,
                _parent_name, _child_pid, is_hidden, _port
            )
        )
        if documented:
            self._populate_documentation(
                misp_object = json.loads(misp_object.to_json()),
                indicator = indicator
            )

    def test_stix21_bundle_with_process_indicator_object(self):
        self._check_bundle_with_process_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_process_indicator_object()
        )

    def test_stix21_bundle_with_process_indicator_object_extension_syntax(self):
        self._check_bundle_with_process_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_process_indicator_object(),
            documented=True
        )

    def _check_bundle_with_process_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, grouping, observed_data, process, parent_image, parent_process,
         child_process, image, indicator, relationship) = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        process_ref = self._check_observed_data_object(misp_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            misp_object.uuid, process.id.split('--')[1],
            process_ref.split('--')[1], indicator.id.split('--')[1]
        )
        name, parent_process_name = self._check_process_observable_object(
            misp_object.attributes,
            {
                process.id: process,
                parent_process.id: parent_process,
                parent_image.id: parent_image,
                child_process.id: child_process,
                image.id: image
            },
            pattern
        )
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, self._custom_value(process, 'x_misp_name'))
        self.assertEqual(parent_process_name.type, 'text')
        self.assertEqual(parent_process_name.object_relation, 'parent-process-name')
        self.assertEqual(
            parent_process_name.value, self._custom_value(parent_process, 'x_misp_process_name')
        )
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), observed_data=[
                    observed_data, process, parent_image, parent_process,
                    child_process, image, indicator, relationship
                ]
            )

    def test_stix21_bundle_with_process_observable_object(self):
        self._check_bundle_with_process_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_process_observable_object()
        )

    def test_stix21_bundle_with_process_observable_object_extension_syntax(self):
        self._check_bundle_with_process_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_process_observable_object(),
            documented=True
        )

    def _check_bundle_with_registry_key_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        key, last_modified, *attributes = misp_object.attributes
        _key, modified_time, *patterns = pattern[1:-1].split(' AND ')
        self._check_registry_key_indicator_object(
            (key, *attributes, last_modified), (_key, *patterns, modified_time)
        )
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_registry_key_indicator_object(self):
        self._check_bundle_with_registry_key_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_registry_key_indicator_object()
        )

    def test_stix21_bundle_with_registry_key_indicator_object_extension_syntax(self):
        self._check_bundle_with_registry_key_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_registry_key_indicator_object(),
            documented=True
        )

    def _check_bundle_with_registry_key_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, registry_key, indicator, relationship = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        registry_key_ref = self._check_observed_data_object(misp_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            misp_object.uuid, registry_key.id.split('--')[1],
            registry_key_ref.split('--')[1], indicator.id.split('--')[1]
        )
        modified_time = self._check_registry_key_observable_object(
            misp_object.attributes, registry_key, pattern
        )
        self.assertEqual(modified_time.type, 'datetime')
        self.assertEqual(modified_time.object_relation, 'last-modified')
        self.assertEqual(modified_time.value, registry_key.modified_time)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                observed_data=[observed_data, registry_key, indicator, relationship]
            )

    def test_stix21_bundle_with_registry_key_observable_object(self):
        self._check_bundle_with_registry_key_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_registry_key_observable_object()
        )

    def test_stix21_bundle_with_registry_key_observable_object_extension_syntax(self):
        self._check_bundle_with_registry_key_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_registry_key_observable_object(),
            documented=True
        )

    def _check_bundle_with_script_objects(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, malware, tool = self._bundle_objects(bundle)
        script_from_malware, script_from_tool = self._check_misp_event_features_from_grouping(
            event,
            grouping
        )
        language, state = self._check_script_object(script_from_malware, malware)
        self.assertEqual([language.value], malware.implementation_languages)
        self.assertEqual(state.value, 'Malicious')
        if documented:
            self._populate_documentation(
                misp_object = json.loads(script_from_malware.to_json()),
                malware = malware,
                name = 'Script object where state is "Malicious"'
            )
        language, state = self._check_script_object(script_from_tool, tool)
        self.assertEqual(
            language.value,
            self._custom_value(tool, 'x_misp_language')
        )
        self.assertEqual(state.value, 'Harmless')
        if documented:
            self._populate_documentation(
                misp_object = json.loads(script_from_tool.to_json()),
                tool = tool,
                name = 'Script object where state is not "Malicious"'
            )

    def test_stix21_bundle_with_script_objects(self):
        self._check_bundle_with_script_objects(
            TestInternalSTIX21Bundles.get_bundle_with_script_objects()
        )

    def test_stix21_bundle_with_script_objects_extension_syntax(self):
        self._check_bundle_with_script_objects(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_script_objects(),
            documented=True
        )

    def _check_bundle_with_url_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_url_indicator_object(misp_object.attributes, pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_url_indicator_object(self):
        self._check_bundle_with_url_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_url_indicator_object()
        )

    def test_stix21_bundle_with_url_indicator_object_extension_syntax(self):
        self._check_bundle_with_url_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_url_indicator_object(),
            documented=True
        )

    def _check_bundle_with_url_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, url, indicator, relationship = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        url_ref = self._check_observed_data_object(misp_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            misp_object.uuid, url.id.split('--')[1],
            url_ref.split('--')[1], indicator.id.split('--')[1]
        )
        self._check_url_observable_object(misp_object.attributes, url, pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                observed_data=[observed_data, url, indicator, relationship]
            )

    def test_stix21_bundle_with_url_observable_object(self):
        self._check_bundle_with_url_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_url_observable_object()
        )

    def test_stix21_bundle_with_url_observable_object_extension_syntax(self):
        self._check_bundle_with_url_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_url_observable_object(),
            documented=True
        )

    def _check_bundle_with_vulnerability_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, vulnerability = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_vulnerability_object(misp_object, vulnerability)
        if documented:
            self._populate_documentation(
                misp_object = json.loads(misp_object.to_json()),
                vulnerability = vulnerability
            )

    def test_stix21_bundle_with_vulnerability_object(self):
        self._check_bundle_with_vulnerability_object(
            TestInternalSTIX21Bundles.get_bundle_with_vulnerability_object()
        )

    def test_stix21_bundle_with_vulnerability_object_extension_syntax(self):
        self._check_bundle_with_vulnerability_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_vulnerability_object(),
            documented=True
        )

    def test_stix21_bundle_with_vulnerability_object_without_external_references(self):
        bundle = (
            TestInternalSTIX21Bundles
            .get_bundle_with_vulnerability_object_without_external_references()
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(self.parser.errors, {})
        event = self.parser.misp_event
        _, grouping, vulnerability = bundle.objects
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        self._check_vulnerability_object_without_external_references(
            misp_object, vulnerability
        )

    def _check_bundle_with_x509_indicator_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, indicator = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_x509_indicator_object(misp_object.attributes, pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()), indicator=indicator
            )

    def test_stix21_bundle_with_x509_indicator_object(self):
        self._check_bundle_with_x509_indicator_object(
            TestInternalSTIX21Bundles.get_bundle_with_x509_indicator_object()
        )

    def test_stix21_bundle_with_x509_indicator_object_extension_syntax(self):
        self._check_bundle_with_x509_indicator_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_x509_indicator_object(),
            documented=True
        )

    def _check_bundle_with_x509_observable_object(self, bundle, documented=False):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, grouping, observed_data, x509, indicator, relationship = self._bundle_objects(bundle)
        misp_object = self._check_misp_event_features_from_grouping(event, grouping)[0]
        x509_ref = self._check_observed_data_object(misp_object, observed_data)[0]
        pattern = self._get_compiled_pattern(indicator)
        self._assert_multiple_equal(
            misp_object.uuid, x509.id.split('--')[1], x509_ref.split('--')[1],
            indicator.id.split('--')[1]
        )
        self._check_x509_observable_object(misp_object.attributes, x509, pattern)
        if documented:
            self._populate_documentation(
                misp_object=json.loads(misp_object.to_json()),
                observed_data=[observed_data, x509, indicator, relationship]
            )

    def test_stix21_bundle_with_x509_observable_object(self):
        self._check_bundle_with_x509_observable_object(
            TestInternalSTIX21Bundles.get_bundle_with_x509_observable_object()
        )

    def test_stix21_bundle_with_x509_observable_object_extension_syntax(self):
        self._check_bundle_with_x509_observable_object(
            TestInternalSTIX21Bundles.get_extension_syntax_bundle_with_x509_observable_object(),
            documented=True
        )
