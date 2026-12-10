#!/usr/bin/env python
# -*- coding: utf-8 -*-

import json
from uuid import uuid5
from .test_internal_stix20_bundles import (
    TestInternalSTIX20Bundles, TLP_1_0_EXPECTED_TAGS)
from ._test_stix import TestSTIX20
from ._test_stix_import import (
    SANITISED_TAG_PREDICATE, SANITISED_TAG_VALUE, SMUGGLING_TAG_PREDICATE,
    SMUGGLING_TAG_VALUE, UNUSABLE_TAG_SLOT, TestInternalSTIX2Import,
    TestSTIX20Import, UUIDv4)


class TestInternalSTIX20Import(TestInternalSTIX2Import, TestSTIX20, TestSTIX20Import):

    ############################################################################
    #                   SPECIFIC STIX 2.0 CHECKING FUNCTIONS                   #
    ############################################################################

    def _check_misp_note(self, misp_note, stix_note):
        self.assertEqual(misp_note.uuid, stix_note.id.split('--')[1])
        self.assertEqual(misp_note.note, stix_note.x_misp_note)
        self.assertEqual(misp_note.created, stix_note.created)
        self.assertEqual(misp_note.modified, stix_note.modified)
        self.assertEqual(misp_note.language, stix_note.x_misp_language)
        self.assertEqual(misp_note.authors, stix_note.x_misp_author)

    def _check_misp_opinion(self, misp_opinion, stix_opinion):
        self.assertEqual(misp_opinion.uuid, stix_opinion.id.split('--')[1])
        self.assertEqual(misp_opinion.uuid, stix_opinion.id.split('--')[1])
        self.assertEqual(misp_opinion.opinion, stix_opinion.x_misp_opinion)
        self.assertEqual(misp_opinion.created, stix_opinion.created)
        self.assertEqual(misp_opinion.modified, stix_opinion.modified)
        self.assertEqual(misp_opinion.comment, stix_opinion.x_misp_comment)
        self.assertEqual(misp_opinion.authors, stix_opinion.x_misp_author)

    def _check_observed_data_attribute(self, attribute, observed_data):
        self.assertEqual(attribute.uuid, observed_data.id.split('--')[1])
        self._assert_multiple_equal(
            attribute.timestamp,
            observed_data.created,
            observed_data.modified
        )
        self._check_attribute_labels(attribute, observed_data.labels)
        return observed_data.objects

    def _check_observed_data_object(self, misp_object, observed_data):
        self.assertEqual(misp_object.uuid, observed_data.id.split('--')[1])
        self._assert_multiple_equal(
            misp_object.timestamp, observed_data.created, observed_data.modified
        )
        self._check_object_labels(misp_object, observed_data.labels)
        return observed_data.objects

    ############################################################################
    #                      CLASSIFICATION OVERRIDE TESTS                       #
    ############################################################################

    def test_stix20_classification_auto_detection_warns_and_explicit_is_silent(self):
        from misp_stix_converter import stix_2_to_misp
        from pathlib import Path
        from tempfile import TemporaryDirectory
        bundle = TestInternalSTIX20Bundles.get_bundle_with_domain_indicator_attribute()
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'internal.stix20.json'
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

    def test_stix20_classification_forced_external_warns_on_mismatch(self):
        from misp_stix_converter import stix_2_to_misp
        from pathlib import Path
        from tempfile import TemporaryDirectory
        bundle = TestInternalSTIX20Bundles.get_bundle_with_domain_indicator_attribute()
        with TemporaryDirectory() as tmp_dir:
            filename = Path(tmp_dir) / 'internal.stix20.json'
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

    def test_stix20_record_classification_on_internal_content(self):
        self._check_record_classification_on_internal_content(
            TestInternalSTIX20Bundles.get_bundle_with_domain_indicator_attribute()
        )

    def test_stix20_detection_logs_a_warning(self):
        from misp_stix_converter.tools.stix2_to_misp_helpers import (
            is_stix2_from_misp)
        bundle = TestInternalSTIX20Bundles.get_bundle_with_domain_indicator_attribute()
        with self.assertLogs('misp_stix_converter', level='WARNING'):
            self.assertTrue(is_stix2_from_misp(bundle.objects))

    def test_stix20_output_writes_are_owner_only_and_refuse_to_overwrite(self):
        from misp_stix_converter import stix_2_to_misp
        from pathlib import Path
        from tempfile import TemporaryDirectory
        bundles = TestInternalSTIX20Bundles
        with TemporaryDirectory() as tmp_dir:
            single = Path(tmp_dir) / 'single.stix20.json'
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
            multiple = Path(tmp_dir) / 'multiple.stix20.json'
            with open(multiple, 'wt', encoding='utf-8') as f:
                f.write(bundles.get_bundle_with_multiple_reports().serialize())
            self._check_output_write_safety(stix_2_to_misp, multiple)

    def _multiple_reports_file(self, directory):
        # 2 Reports, so `single_event` alone selects which branch builds the
        # output path
        from pathlib import Path
        filename = Path(directory) / 'multiple.stix20.json'
        with open(filename, 'wt', encoding='utf-8') as f:
            f.write(
                TestInternalSTIX20Bundles.
                get_bundle_with_multiple_reports().serialize()
            )
        return filename

    def test_stix20_output_dir_takes_a_str_and_is_created(self):
        from misp_stix_converter import stix_2_to_misp
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp_dir:
            self._check_output_dir_handling(
                stix_2_to_misp, self._multiple_reports_file(tmp_dir),
                outputs=2
            )

    def test_stix20_output_dir_refuses_an_existing_file(self):
        from misp_stix_converter import stix_2_to_misp
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp_dir:
            self._check_output_dir_refuses_a_file(
                stix_2_to_misp, self._multiple_reports_file(tmp_dir),
                Path(tmp_dir) / 'not-a-directory'
            )

    def test_stix20_classification_rejects_invalid_value(self):
        from misp_stix_converter import stix_2_to_misp
        with self.assertRaises(ValueError):
            stix_2_to_misp('unused.json', classification='banana')

    def test_stix20_object_template_name_validation(self):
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

    def test_stix20_duplicate_invalid_marking_definitions_are_reported(self):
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
                'spec_version': '2.0',
                'objects': [
                    {
                        'type': 'identity',
                        'id': 'identity--a0c22599-9e58-4da4-96ac-7051603fa951',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'MISP-Project',
                        'identity_class': 'organization'
                    },
                    {
                        'type': 'report',
                        'id': 'report--a6ef17d6-91cb-4a05-b10b-2f045daf874c',
                        'created_by_ref': 'identity--a0c22599-9e58-4da4-96ac-7051603fa951',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'MISP-STIX-Converter test event',
                        'published': '2020-10-25T16:22:00Z',
                        'labels': [
                            'Threat-Report', 'misp:tool="MISP-STIX-Converter"'
                        ],
                        'object_refs': [
                            'observed-data--11111111-1111-4111-8111-111111111111'
                        ]
                    },
                    {
                        'type': 'observed-data',
                        'id': 'observed-data--11111111-1111-4111-8111-111111111111',
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'first_observed': '2020-10-25T16:22:00Z',
                        'last_observed': '2020-10-25T16:22:00Z',
                        'number_observed': 1,
                        'objects': {
                            '0': {'type': 'ipv4-addr', 'value': '10.0.0.1'}
                        },
                        'labels': [
                            'misp:type="ip-src"',
                            'misp:category="Network activity"'
                        ],
                        'object_marking_refs': [marking_id]
                    },
                    *self._invalid_tlp_markings(marking_id, 'white', 'red')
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

    def test_stix20_dangling_object_refs_are_reported(self):
        # A Marking Definition reference an Internal Report leaves dangling
        # used to be reported as an unknown object *type* - the type is known,
        # the object under that id is what the bundle never carried.
        dangling_refs = (
            'indicator--22222222-2222-4222-8222-222222222222',
            'marking-definition--33333333-3333-4333-8333-333333333333',
            'observed-data--44444444-4444-4444-8444-444444444444'
        )
        bundle = self._load_stix20_content_with_object_refs(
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

    def test_stix20_resolved_object_refs_are_not_reported(self):
        # Every reference the bundle carries an object for: nothing lost,
        # nothing to say.
        bundle = self._load_stix20_content_with_object_refs(internal=True)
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
            internal=True,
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
        # The invalid objects path is the loader's, shared with the External
        # parser - the sweep reporting what it diverted is shared too.
        indicator_id = 'indicator--44444444-4444-4444-8444-444444444444'
        marking_id = 'marking-definition--55555555-5555-4555-8555-555555555555'
        bundle = self._load_stix20_content_with_object_refs(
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

    def test_stix20_referenced_invalid_objects_are_reported_once(self):
        # A reference to an invalid object already names it: the end-of-parse
        # sweep stays silent about a loss the reference surfaced.
        indicator_id = 'indicator--44444444-4444-4444-8444-444444444444'
        bundle = self._load_stix20_content_with_object_refs(
            internal=True,
            carried=(self._invalid_indicator(indicator_id),)
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self._check_dangling_object_ref_error(indicator_id, self.parser.errors)
        self._check_unreferenced_invalid_object_error_absence(
            self.parser.errors
        )

    def test_stix20_dash_meta_fields_are_frozen(self):
        self._check_dash_meta_fields_are_frozen()

    def test_stix20_galaxy_meta_keys_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_galaxy_meta_keys_round_trip(MISPtoSTIX20Parser())

    def test_stix20_custom_galaxy_meta_keys_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_custom_galaxy_meta_keys_round_trip(MISPtoSTIX20Parser())

    def test_stix20_pre_channel_galaxy_meta_keys(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_pre_channel_galaxy_meta_keys(MISPtoSTIX20Parser())

    def test_stix20_unknown_original_names_entry(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_unknown_original_names_entry(MISPtoSTIX20Parser())

    def test_stix20_unknown_original_names_entry_on_a_custom_galaxy(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_unknown_original_names_entry_on_a_custom_galaxy(
            MISPtoSTIX20Parser()
        )

    def test_stix20_colliding_galaxy_meta_keys_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_colliding_galaxy_meta_keys_round_trip(MISPtoSTIX20Parser())

    def test_stix20_first_and_last_seen_galaxy_meta_round_trip(self):
        # On the five types with no such property, whose top-level property
        # raised at export or, with other custom properties, was dropped
        from misp_stix_converter import MISPtoSTIX20Parser
        from .test_events import (
            get_event_with_galaxies_with_first_and_last_seen_as_only_leftovers)
        event = get_event_with_galaxies_with_first_and_last_seen_as_only_leftovers()
        export_parser = MISPtoSTIX20Parser()
        export_parser.parse_misp_event(event['Event'])
        self.parser.load_stix_bundle(export_parser.bundle)
        self.parser.parse_stix_bundle()
        clusters = {
            cluster.uuid: cluster
            for galaxy in self.parser.misp_event.galaxies
            for cluster in galaxy.clusters
        }
        *galaxies, _ = event['Event']['Galaxy']
        self.assertEqual(len(galaxies), 5)
        for galaxy in galaxies:
            cluster = galaxy['GalaxyCluster'][0]
            meta = clusters[cluster['uuid']].meta
            for field in ('first_seen', 'last_seen'):
                self.assertEqual(
                    self._meta_elements(meta[field]), cluster['meta'][field]
                )
        self.assertEqual(dict(self.parser.warnings), {})
        self.assertEqual(dict(self.parser.errors), {})

    def test_stix20_every_template_relation_folds_back(self):
        self._check_every_template_relation_folds_back()

    def test_stix20_no_template_folds_two_relations_to_one_name(self):
        self._check_no_template_folds_two_relations_to_one_name()

    def test_stix20_static_custom_property_entries_agree_with_the_template(self):
        self._check_static_custom_property_entries_agree_with_the_template()

    def test_stix20_bundle_with_tlp_1_0_markings(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_tlp_1_0_markings()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self._check_tlp_marking_tags(event.attributes, TLP_1_0_EXPECTED_TAGS)

    def test_stix20_bundle_with_AS_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_AS_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)["0"]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, "AS")
        self.assertEqual(attribute.value, f"AS{observable.number}")
        self.assertTrue(attribute.to_ids)

    def test_stix20_bundle_with_AS_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_AS_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'AS')
        self.assertEqual(attribute.value, f'AS{self._get_pattern_value(pattern[1:-1])}')
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_AS_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_AS_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.type, 'AS')
        self.assertEqual(attribute.value, f'AS{observable.number}')
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=observed_data
        )

    def test_stix20_bundle_with_and_in_attachment_indicator_attribute_value(self):
        # An attachment with no data, its name compared alone
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_attachment_indicator_attribute_without_data(),
            'attachment.test'
        )

    def test_stix20_bundle_with_and_in_github_username_indicator_attribute_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_github_username_indicator_attribute(),
            'chrisr3d'
        )

    def test_stix20_bundle_with_and_in_hash_composite_indicator_attribute_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_hash_composite_indicator_attributes(),
            'filename1'
        )

    def test_stix20_bundle_with_and_in_ip_port_indicator_attribute_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_ip_port_indicator_attributes(),
            '1.2.3.4'
        )

    def test_stix20_bundle_with_and_in_malware_sample_indicator_attribute_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_malware_sample_indicator_attribute(),
            'oui'
        )

    def test_stix20_bundle_with_and_in_regkey_value_indicator_attribute_value(self):
        # The key, as the pattern escapes it
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_regkey_value_indicator_attribute(),
            r'HKLM\\Software\\mthjk'
        )

    def test_stix20_bundle_with_attachment_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_attachment_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_attribute(attribute, observed_data)
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        file_observable, artifact_observable = observables.values()
        self.assertEqual(attribute.type, "attachment")
        self.assertEqual(attribute.value, file_observable.name)
        self.assertEqual(
            self._get_data_value(attribute.data), artifact_observable.payload_bin
        )
        self.assertTrue(attribute.to_ids)

    def test_stix20_bundle_with_attachment_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_attachment_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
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

    def test_stix20_bundle_with_attachment_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_attachment_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_attribute(attribute, observed_data)
        file_observable, artifact_observable = observables.values()
        self.assertEqual(attribute.type, 'attachment')
        self.assertEqual(attribute.value, file_observable.name)
        self.assertEqual(self._get_data_value(attribute.data), artifact_observable.payload_bin)
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=observed_data
        )

    def test_stix20_bundle_with_campaign_name_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_campaign_name_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, campaign = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        self._check_campaign_name_attribute(attribute, campaign)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), campaign=campaign
        )

    def test_stix20_bundle_with_custom_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_custom_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *custom_attributes = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), len(custom_attributes))
        for attribute, custom_attribute in zip(attributes, custom_attributes):
            self._check_custom_attribute(attribute, custom_attribute)

    def test_stix20_bundle_with_domain_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_domain_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, 'domain')
        self.assertEqual(attribute.value, observable.value)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_domain_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_domain_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'domain')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_domain_ip_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_domain_ip_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_attribute(attribute, observed_data)
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        domain, address = observables.values()
        self.assertEqual(attribute.type, "domain|ip")
        self.assertEqual(attribute.value, f"{domain.value}|{address.value}")
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_domain_ip_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_domain_ip_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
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

    def test_stix20_bundle_with_domain_ip_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_domain_ip_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        domain, address = self._check_observed_data_attribute(attribute, observed_data).values()
        self.assertEqual(attribute.type, 'domain|ip')
        self.assertEqual(attribute.value, f'{domain.value}|{address.value}')
        self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_domain_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_domain_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.type, 'domain')
        self.assertEqual(attribute.value, observable.value)
        self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_email_attachment_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_attachment_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        message, file_object = self._check_observed_data_attribute(attribute, observed_data).values()
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, 'email-attachment')
        self._assert_multiple_equal(
            attribute.value, file_object.name,
            message.body_multipart[0]['content_disposition'].split('=')[1].strip("'")
        )
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_email_attachment_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_attachment_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-attachment')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_email_attachment_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_attachment_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        message, file_object = self._check_observed_data_attribute(attribute, observed_data).values()
        self.assertEqual(attribute.type, 'email-attachment')
        self._assert_multiple_equal(
            attribute.value, file_object.name,
            message.body_multipart[0]['content_disposition'].split('=')[1].strip("'")
        )
        self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_email_object_with_artifact_attachment_observable_object(self):
        # Regression test: an email-message body_multipart part whose
        # body_raw_ref is an `artifact` (not a `file`) used to raise
        # AttributeError, because the content value was built with
        # `value.split('=').strip("'")` -- .strip() called on the list
        # returned by split(), instead of on the split-out string.
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_object_with_artifact_attachment_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        message, artifact_object = observed_data.objects.values()
        self.assertEqual(misp_object.name, 'email')
        attachment = misp_object.attributes[-1]
        self.assertEqual(attachment.type, 'email-attachment')
        self.assertEqual(
            attachment.value,
            message.body_multipart[0]['content_disposition'].split('=', 1)[-1].strip("'")
        )
        self.assertEqual(
            self._get_data_value(attachment.data), artifact_object.payload_bin
        )

    def test_stix20_bundle_with_email_object_with_screenshot_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_object_with_screenshot_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        _, file_object, artifact_object = observed_data.objects.values()
        self.assertEqual(misp_object.name, 'email')
        _, attachment, screenshot = misp_object.attributes
        self.assertEqual(attachment.type, 'email-attachment')
        self.assertEqual(attachment.object_relation, 'attachment')
        self.assertEqual(attachment.value, file_object.name)
        self.assertEqual(screenshot.type, 'attachment')
        self.assertEqual(screenshot.object_relation, 'screenshot')
        self.assertEqual(screenshot.value, artifact_object.x_misp_filename)
        self.assertEqual(
            self._get_data_value(screenshot.data), artifact_object.payload_bin
        )

    def test_stix20_bundle_with_email_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)["0"]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, "email")
        self.assertEqual(attribute.value, observable.value)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_email_body_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_body_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, 'email-body')
        self.assertEqual(attribute.value, observable.body)
        self.assertTrue(attribute.to_ids)

    def test_stix20_bundle_with_email_body_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_body_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-body')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_email_body_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_body_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.type, 'email-body')
        self.assertEqual(attribute.value, observable.body)
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=observed_data
        )

    def test_stix20_bundle_with_email_destination_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_destination_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['1']
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, 'email-dst')
        self.assertEqual(attribute.value, observable.value)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_email_destination_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_destination_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-dst')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_email_destination_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_destination_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['1']
        self.assertEqual(attribute.type, 'email-dst')
        self.assertEqual(attribute.value, observable.value)
        self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_email_header_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_header_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, 'email-header')
        self.assertEqual(attribute.value, observable.received_lines[0])
        self.assertTrue(attribute.to_ids)

    def test_stix20_bundle_with_email_header_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_header_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-header')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_email_header_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_header_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.type, 'email-header')
        self.assertEqual(attribute.value, observable.received_lines[0])
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=observed_data
        )

    def test_stix20_bundle_with_email_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_email_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.type, 'email')
        self.assertEqual(attribute.value, observable.value)
        self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_email_reply_to_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_reply_to_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, 'email-reply-to')
        self.assertEqual(attribute.value, observable.additional_header_fields['Reply-To'])
        self.assertTrue(attribute.to_ids)

    def test_stix20_bundle_with_email_reply_to_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_reply_to_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-reply-to')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_email_reply_to_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_reply_to_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.type, 'email-reply-to')
        self.assertEqual(attribute.value, observable.additional_header_fields['Reply-To'])
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=observed_data
        )

    def test_stix20_bundle_with_email_source_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_source_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['1']
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, 'email-src')
        self.assertEqual(attribute.value, observable.value)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_email_source_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_source_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-src')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_email_source_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_source_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['1']
        self.assertEqual(attribute.type, 'email-src')
        self.assertEqual(attribute.value, observable.value)
        self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_email_subject_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_subject_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, 'email-subject')
        self.assertEqual(attribute.value, observable.subject)
        self.assertTrue(attribute.to_ids)

    def test_stix20_bundle_with_email_subject_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_subject_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-subject')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_email_subject_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_subject_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.type, 'email-subject')
        self.assertEqual(attribute.value, observable.subject)
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=observed_data
        )

    def test_stix20_bundle_with_email_x_mailer_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_x_mailer_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, 'email-x-mailer')
        self.assertEqual(attribute.value, observable.additional_header_fields['X-Mailer'])
        self.assertTrue(attribute.to_ids)

    def test_stix20_bundle_with_email_x_mailer_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_x_mailer_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'email-x-mailer')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_email_x_mailer_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_x_mailer_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.type, 'email-x-mailer')
        self.assertEqual(attribute.value, observable.additional_header_fields['X-Mailer'])
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=observed_data
        )

    def test_stix20_bundle_with_filename_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_filename_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, 'filename')
        self.assertEqual(attribute.value, observable.name)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_filename_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_filename_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'filename')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_filename_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_filename_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.type, 'filename')
        self.assertEqual(attribute.value, observable.name)
        self.assertFalse(attribute.to_ids)

    def test_stix20_bundl_with_github_username_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_github_username_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'github-username')
        self.assertEqual(
            attribute.value,
            self._get_pattern_value(pattern[1:-1].split(' AND ')[1])
        )
        self._populate_documentation(
            attribute = json.loads(attribute.to_json()),
            indicator = indicator
        )

    def test_stix20_bundle_with_hash_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_hash_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *stix_objects = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 19)
        grouped_objects = [stix_objects[i:i+3] for i in range(0, len(stix_objects), 3)]
        for attribute, objects in zip(attributes, grouped_objects):
            observed_data, indicator, relationship = objects
            observable = self._check_observed_data_attribute(attribute, observed_data)['0']
            self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
            hash_type = self.hash_types_mapping(attribute.type)
            self.assertEqual(attribute.value, observable.hashes[hash_type])
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()),
                observed_data=[observed_data, indicator, relationship]
            )

    def test_stix20_bundle_with_hash_composite_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_hash_composite_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *stix_objects = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 18)
        grouped_objects = [stix_objects[i:i+3] for i in range(0, len(stix_objects), 3)]
        for attribute, objects in zip(attributes, grouped_objects):
            observed_data, indicator, relationship = objects
            observable = self._check_observed_data_attribute(attribute, observed_data)['0']
            self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
            filename, hash_value = attribute.value.split('|')
            hash_type = self.hash_types_mapping(attribute.type.split('|')[1])
            self.assertEqual(filename, observable.name)
            self.assertEqual(hash_value, observable.hashes[hash_type])
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()),
                observed_data=[observed_data, indicator, relationship]
            )

    def test_stix20_bundle_with_hash_composite_indicator_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_hash_composite_indicator_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *indicators = bundle.objects
        attributes = self._check_misp_event_features(event, report)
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

    def test_stix20_bundle_with_hash_composite_observable_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_hash_composite_observable_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *observables = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 18)
        for attribute, observed_data in zip(attributes, observables):
            observable = self._check_observed_data_attribute(attribute, observed_data)['0']
            filename, hash_value = attribute.value.split('|')
            hash_type = self.hash_types_mapping(attribute.type.split('|')[1])
            self.assertEqual(filename, observable.name)
            self.assertEqual(hash_value, observable.hashes[hash_type])
            self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_hash_indicator_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_hash_indicator_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *indicators = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 19)
        for attribute, indicator in zip(attributes, indicators):
            pattern = self._check_indicator_attribute(attribute, indicator)
            self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()), indicator=indicator
            )

    def test_stix20_bundle_with_hash_observable_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_hash_observable_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *observables = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 19)
        for attribute, observed_data in zip(attributes, observables):
            observable = self._check_observed_data_attribute(attribute, observed_data)['0']
            hash_type = self.hash_types_mapping(attribute.type)
            self.assertEqual(attribute.value, observable.hashes[hash_type])
            self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_hostname_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_hostname_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, 'hostname')
        self.assertEqual(attribute.value, observable.value)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_hostname_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_hostname_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'hostname')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_hostname_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_hostname_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.type, 'hostname')
        self.assertEqual(attribute.value, observable.value)
        self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_hostname_port_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_hostname_port_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_attribute(attribute, observed_data)
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        domain, network = observables.values()
        self.assertEqual(attribute.type, 'hostname|port')
        self.assertEqual(attribute.value, f'{domain.value}|{network.dst_port}')
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_hostname_port_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_hostname_port_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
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

    def test_stix20_bundle_with_hostname_port_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_hostname_port_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        domain, network = self._check_observed_data_attribute(attribute, observed_data).values()
        self.assertEqual(attribute.type, 'hostname|port')
        self.assertEqual(attribute.value, f'{domain.value}|{network.dst_port}')
        self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_http_indicator_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_http_indicator_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *indicators = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 2)
        types = ('http-method', 'user-agent')
        for attribute, indicator, attribute_type in zip(attributes, indicators, types):
            pattern = self._check_indicator_attribute(attribute, indicator)
            self.assertEqual(attribute.type, attribute_type)
            self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
            self._populate_documentation(
                attribute = json.loads(attribute.to_json()),
                indicator = indicator
            )

    def test_stix20_bundle_with_ip_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_ip_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *stix_objects = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 2)
        grouped_objects = [stix_objects[i:i+3] for i in range(0, len(stix_objects), 3)]
        for attribute, objects in zip(attributes, grouped_objects):
            observed_data, indicator, relationship = objects
            address = self._check_observed_data_attribute(attribute, observed_data)['1']
            feature = attribute.type.split('-')[1]
            self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
            self.assertEqual(attribute.type, f'ip-{feature}')
            self.assertEqual(attribute.value, address.value)
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()),
                observed_data=[observed_data, indicator, relationship]
            )

    def test_stix20_bundle_with_ip_indicator_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_ip_indicator_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *indicators = bundle.objects
        attributes = self._check_misp_event_features(event, report)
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

    def test_stix20_bundle_with_ip_observable_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_ip_observable_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *observables = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 2)
        for attribute, observed_data in zip(attributes, observables):
            address = self._check_observed_data_attribute(attribute, observed_data)['1']
            feature = attribute.type.split('-')[1]
            self.assertEqual(attribute.type, f'ip-{feature}')
            self.assertEqual(attribute.value, address.value)
            self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_ip_port_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_ip_port_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *stix_objects = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 2)
        grouped_objects = [stix_objects[i:i+3] for i in range(0, len(stix_objects), 3)]
        for attribute, objects in zip(attributes, grouped_objects):
            observed_data, indicator, relationship = objects
            network, address = self._check_observed_data_attribute(attribute, observed_data).values()
            feature = attribute.type.split('|')[0].split('-')[1]
            ip_value, port_value = attribute.value.split('|')
            self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
            self.assertEqual(attribute.type, f'ip-{feature}|port')
            self.assertEqual(ip_value, address.value)
            self.assertEqual(int(port_value), getattr(network, f"{feature}_port"))
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()),
                observed_data=[observed_data, indicator, relationship]
            )

    def test_stix20_bundle_with_ip_port_indicator_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_ip_port_indicator_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *indicators = bundle.objects
        attributes = self._check_misp_event_features(event, report)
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

    def test_stix20_bundle_with_ip_port_observable_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_ip_port_observable_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *observables = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 2)
        for attribute, observed_data in zip(attributes, observables):
            network, address = self._check_observed_data_attribute(attribute, observed_data).values()
            feature = attribute.type.split('|')[0].split('-')[1]
            self.assertEqual(attribute.type, f'ip-{feature}|port')
            ip_value, port_value = attribute.value.split('|')
            self.assertEqual(ip_value, address.value)
            self.assertEqual(int(port_value), getattr(network, f"{feature}_port"))
            self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_mac_address_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_mac_address_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, 'mac-address')
        self.assertEqual(attribute.value, observable.value)
        self.assertTrue(attribute.to_ids)

    def test_stix20_bundle_with_mac_address_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_mac_address_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'mac-address')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_mac_address_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_mac_address_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.type, 'mac-address')
        self.assertEqual(attribute.value, observable.value)
        self.assertFalse(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=observed_data
        )

    def test_stix20_bundle_with_malware_sample_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_malware_sample_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_attribute(attribute, observed_data)
        file_object, artifact = observables.values()
        self.assertEqual(attribute.uuid, indicator.id.split("--")[1])
        self.assertEqual(attribute.type, "malware-sample")
        self.assertEqual(
            attribute.value, f"{file_object.name}|{file_object.hashes['MD5']}"
        )
        self.assertEqual(self._get_data_value(attribute.data), artifact.payload_bin)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, indicator, relationship],
        )

    def test_stix20_bundle_with_malware_sample_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_malware_sample_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'malware-sample')
        filename_pattern, md5_pattern, data_pattern, _ = pattern[1:-1].split(' AND ')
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

    def test_stix20_bundle_with_malware_sample_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_malware_sample_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        file_object, artifact = self._check_observed_data_attribute(attribute, observed_data).values()
        self.assertEqual(attribute.type, 'malware-sample')
        self.assertEqual(attribute.value, f"{file_object.name}|{file_object.hashes['MD5']}")
        self.assertEqual(self._get_data_value(attribute.data), artifact.payload_bin)
        self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_mutex_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_mutex_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)["0"]
        self.assertEqual(attribute.uuid, indicator.id.split("--")[1])
        self.assertEqual(attribute.type, "mutex")
        self.assertEqual(attribute.value, observable.name)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_mutex_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_mutex_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'mutex')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_mutex_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_mutex_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.type, 'mutex')
        self.assertEqual(attribute.value, observable.name)
        self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_port_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_port_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'port')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_regkey_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_regkey_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)["0"]
        self.assertEqual(attribute.uuid, indicator.id.split("--")[1])
        self.assertEqual(attribute.type, "regkey")
        self.assertEqual(attribute.value, observable.key)
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_regkey_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_regkey_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'regkey')
        # The pattern's escapes taken off
        self.assertEqual(attribute.value, 'HKLM\\Software\\mthjk')
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_regkey_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_regkey_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.type, 'regkey')
        self.assertEqual(attribute.value, observable.key)
        self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_regkey_value_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_regkey_value_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.type, 'regkey|value')
        self.assertEqual(attribute.value, f"{observable.key}|{observable['values'][0].data}")
        self.assertTrue(attribute.to_ids)
        self._populate_documentation(
            attribute=json.loads(attribute.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_regkey_value_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_regkey_value_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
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

    def test_stix20_bundle_with_regkey_value_observable_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_regkey_value_observable_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_attribute(attribute, observed_data)['0']
        self.assertEqual(attribute.type, 'regkey|value')
        self.assertEqual(attribute.value, f"{observable.key}|{observable['values'][0].data}")
        self.assertFalse(attribute.to_ids)

    def test_stix20_bundle_with_size_in_bytes_indicator_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_size_in_bytes_indicator_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_attribute(attribute, indicator)
        self.assertEqual(attribute.type, 'size-in-bytes')
        self.assertEqual(attribute.value, self._get_pattern_value(pattern[1:-1]))
        self._populate_documentation(
            attribute = json.loads(attribute.to_json()),
            indicator = indicator
        )

    def test_stix20_bundle_with_url_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_url_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *stix_objects = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 3)
        grouped_objects = [stix_objects[i:i+3] for i in range(0, len(stix_objects), 3)]
        attribute_types = ('link', 'uri', 'url')
        for attribute, objects, attribute_type in zip(attributes, grouped_objects, attribute_types):
            observed_data, indicator, relationship = objects
            url = self._check_observed_data_attribute(attribute, observed_data)['0']
            self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
            self.assertEqual(attribute.type, attribute_type)
            self.assertEqual(attribute.value, url.value)
            self.assertTrue(attribute.to_ids)
            if attribute.type == 'link':
                continue
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()),
                observed_data=[observed_data, indicator, relationship]
            )

    def test_stix20_bundle_with_url_indicator_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_url_indicator_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *indicators = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 3)
        attribute_types = ('link', 'uri', 'url')
        for attribute, indicator, attribute_type in zip(attributes, indicators, attribute_types):
            pattern = self._check_indicator_attribute(attribute, indicator)[1:-1]
            self.assertEqual(attribute.type, attribute_type)
            self.assertEqual(attribute.value, self._get_pattern_value(pattern))
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()), indicator=indicator
            )

    def test_stix20_bundle_with_url_observable_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_url_observable_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *observables = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 3)
        attribute_types = ('link', 'uri', 'url')
        for attribute, observed_data, attribute_type in zip(attributes, observables, attribute_types):
            url = self._check_observed_data_attribute(attribute, observed_data)['0']
            self.assertEqual(attribute.type, attribute_type)
            self.assertEqual(attribute.value, url.value)
            self.assertFalse(attribute.to_ids)
            if attribute.type != 'link':
                continue
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()),
                observed_data=observed_data
            )

    def test_stix20_bundle_with_vulnerability_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_vulnerability_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, vulnerability = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        self._check_vulnerability_attribute(attribute, vulnerability)
        self._populate_documentation(
            attribute = json.loads(attribute.to_json()),
            vulnerability = vulnerability
        )

    def test_stix20_bundle_with_x509_fingerprint_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_x509_fingerprint_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *stix_objects = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 3)
        grouped_objects = [stix_objects[i:i+3] for i in range(0, len(stix_objects), 3)]
        hash_types = ('md5', 'sha1', 'sha256')
        for attribute, objects, hash_type in zip(attributes, grouped_objects, hash_types):
            observed_data, indicator, relationship = objects
            observable = self._check_observed_data_attribute(attribute, observed_data)['0']
            self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
            self.assertEqual(attribute.type, f'x509-fingerprint-{hash_type}')
            hash_type = self.hash_types_mapping(attribute.type.split('-')[-1])
            self.assertEqual(attribute.value, observable.hashes[hash_type])
            self.assertTrue(attribute.to_ids)
            self._populate_documentation(
                attribute=json.loads(attribute.to_json()),
                observed_data=[observed_data, indicator, relationship]
            )

    def test_stix20_bundle_with_x509_fingerprint_indicator_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_x509_fingerprint_indicator_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *indicators = bundle.objects
        attributes = self._check_misp_event_features(event, report)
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

    def test_stix20_bundle_with_x509_fingerprint_observable_attributes(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_x509_fingerprint_observable_attributes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *observables = bundle.objects
        attributes = self._check_misp_event_features(event, report)
        self.assertEqual(len(attributes), 3)
        hash_types = ('md5', 'sha1', 'sha256')
        for attribute, observed_data, hash_type in zip(attributes, observables, hash_types):
            observable = self._check_observed_data_attribute(attribute, observed_data)['0']
            self.assertEqual(attribute.type, f'x509-fingerprint-{hash_type}')
            hash_type = self.hash_types_mapping(attribute.type.split('-')[-1])
            self.assertEqual(attribute.value, observable.hashes[hash_type])
            self.assertFalse(attribute.to_ids)

    ############################################################################
    #                         MISP EVENTS IMPORT TESTS                         #
    ############################################################################

    def test_stix20_bundle_with_analyst_data(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_analyst_data()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, report, attr_indicator, attr_opinion, observed_data, attr_note,
         obj_indicator, obj_opinion, obj_note, report_note, report_opinion,
         grouping_note) = bundle.objects
        self._check_misp_event_features(event, report)
        attribute1, attribute2 = event.attributes
        self.assertEqual(attribute1.uuid, attr_indicator.id.split('--')[1])
        self._check_misp_opinion(attribute1.opinions[0], attr_opinion)
        self.assertEqual(attribute2.uuid, observed_data.id.split('--')[1])
        self._check_misp_note(attribute2.notes[0], attr_note)
        file_object = event.objects[0]
        self.assertEqual(file_object.uuid, obj_indicator.id.split('--')[1])
        self._check_misp_note(file_object.notes[0], obj_note)
        self._check_misp_opinion(file_object.opinions[0], obj_opinion)
        event_report = event.event_reports[0]
        self.assertEqual(event_report.uuid, report_note.id.split('--')[1])
        self.assertEqual(event_report.content, report_note.x_misp_content)
        self.assertEqual(event_report.name, report_note.x_misp_name)
        self._check_misp_opinion(event_report.opinions[0], report_opinion)
        self._check_misp_note(event.notes[0], grouping_note)

    def test_stix20_bundle_with_analyst_note_and_opinion_sharing_a_uuid(self):
        # MISP keeps notes and opinions in tables of their own, so an Analyst
        # Note and an Analyst Opinion sharing a uuid part cost nothing: both
        # keep it, and nothing is a collision to report.
        bundle = TestInternalSTIX20Bundles.get_bundle_with_analyst_note_and_opinion_sharing_a_uuid()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        *_, opinion, note = bundle.objects
        attribute1, attribute2 = event.attributes
        self._check_misp_opinion(attribute1.opinions[0], opinion)
        self._check_misp_note(attribute2.notes[0], note)
        self.assertEqual(attribute1.opinions[0].uuid, attribute2.notes[0].uuid)
        self._check_uuid_collision_warning_absence(self.parser.warnings)

    def test_stix20_bundle_with_sighting_opinion_and_analyst_note_sharing_a_uuid(self):
        # The Opinion MISP writes a sighting as merges into its attribute
        # without a uuid of its own, so sharing a uuid part with an Analyst
        # Note leaves the note the only record claiming it: nothing to report.
        bundle = TestInternalSTIX20Bundles.get_bundle_with_sighting_opinion_and_analyst_note_sharing_a_uuid()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        note = bundle.objects[3]
        attribute = event.attributes[0]
        self.assertEqual(len(attribute.sightings), 1)
        self.assertEqual(attribute.sightings[0].type, '1')
        self._check_misp_note(attribute.notes[0], note)
        self._check_uuid_collision_warning_absence(self.parser.warnings)

    def test_stix20_bundle_with_colliding_analyst_note_uuids(self):
        # A custom Analyst Note and the 2.1 Note MISP writes the same data as
        # both keep the uuid part of their id, so 2 notes carry one uuid: both
        # stay, the collision is reported.
        bundle = TestInternalSTIX20Bundles.get_bundle_with_colliding_analyst_note_uuids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        *_, note, custom_note = bundle.objects
        record_uuid = custom_note['id'].split('--')[1]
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

    def test_stix20_bundle_with_colliding_analyst_opinion_uuids(self):
        # The same collision through the opinion path: a custom Analyst
        # Opinion and the 2.1 Opinion sharing a uuid part.
        bundle = TestInternalSTIX20Bundles.get_bundle_with_colliding_analyst_opinion_uuids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        *_, opinion, custom_opinion = bundle.objects
        record_uuid = custom_opinion['id'].split('--')[1]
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

    def test_stix20_bundle_with_colliding_event_report_uuids(self):
        # A custom Event Report and the 2.1 Note MISP writes an Event Report
        # as both keep the uuid part of their id, so 2 event reports carry one
        # uuid: both stay, the collision is reported. No 2.1 twin: the custom
        # Event Report is not converted from a 2.1 Bundle.
        bundle = TestInternalSTIX20Bundles.get_bundle_with_colliding_event_report_uuids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        *_, custom_report, report_note = bundle.objects
        record_uuid = custom_report['id'].split('--')[1]
        self.assertEqual(len(event.event_reports), 2)
        for event_report in event.event_reports:
            self.assertEqual(event_report.uuid, record_uuid)
        self._check_uuid_collision_warning(
            record_uuid, (custom_report['id'], report_note['id']),
            self.parser.warnings
        )

    def test_stix20_bundle_with_custom_labels(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_custom_labels()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator, observed_data = bundle.objects
        misp_object, attribute = self._check_misp_event_features(event, report)
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self._assert_multiple_equal(
            attribute.timestamp, indicator.created, indicator.modified
        )
        type_label, category_label, free_tag = indicator.labels
        self.assertEqual(type_label, f'misp:type="{attribute.type}"')
        self.assertEqual(category_label, f'misp:category="{attribute.category}"')
        self.assertEqual(attribute.type, 'domain|ip')
        self.assertEqual(free_tag, attribute.tags[0].name)
        domain, address = indicator.pattern[1:-1].split(' AND ')
        self.assertEqual(
            attribute.value,
            f'{self._get_pattern_value(domain)}|{self._get_pattern_value(address)}'
        )
        self.assertEqual(misp_object.uuid, observed_data.id.split('--')[1])
        self._assert_multiple_equal(
            misp_object.timestamp, observed_data.created, observed_data.modified
        )
        name_label, category_label, free_tag = observed_data.labels
        self.assertEqual(name_label, f'misp:name="{misp_object.name}"')
        self.assertEqual(
            category_label,
            f'misp:meta-category="{getattr(misp_object, "meta-category")}"'
        )
        observables = observed_data.objects
        domain, hostname, port, ip = misp_object.attributes
        self.assertEqual(domain.type, "domain")
        self.assertEqual(domain.object_relation, "domain")
        self.assertEqual(domain.value, observables["0"].value)
        self.assertEqual(free_tag, domain.tags[0].name)
        self.assertEqual(hostname.type, "hostname")
        self.assertEqual(hostname.object_relation, "hostname")
        self.assertEqual(hostname.value, observables["0"].x_misp_hostname)
        self.assertEqual(free_tag, hostname.tags[0].name)
        self.assertEqual(ip.type, "ip-dst")
        self.assertEqual(ip.object_relation, "ip")
        self.assertEqual(ip.value, observables["1"].value)
        self.assertEqual(free_tag, ip.tags[0].name)
        self.assertEqual(port.type, "port")
        self.assertEqual(port.object_relation, "port")
        self.assertEqual(port.value, observables["0"].x_misp_port)
        self.assertEqual(free_tag, port.tags[0].name)

    def test_stix20_bundle_with_dict_form_geolocation_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_dict_form_geolocation_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, location = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        # A Location in a STIX 2.0 Bundle is a plain dict: the labels it is
        # dispatched on and the fields the converter reads both go through the
        # interface a typed object shares, so it converts the way its typed
        # 2.1 counterpart does. STIX 2.1 knows every type these converters
        # take, so it has no dict-form object to test the same way.
        self.assertEqual(self.parser.errors, {})
        attributes = self._check_dict_form_geolocation_object(
            misp_object, location
        )
        self.assertEqual(attributes['region'], location['region'])
        self.assertEqual(attributes['altitude'], location['x_misp_altitude'])
        self.assertEqual(attributes['country'], location['x_misp_country'])
        accuracy = misp_object.attributes[-1]
        self.assertEqual(accuracy.object_relation, 'accuracy-radius')
        self._check_object_attribute_uuid(accuracy, location['id'])

    def test_stix20_bundle_with_dict_form_location_galaxies(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_dict_form_location_galaxies()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, location1, location2 = bundle.objects
        self._check_misp_event_features(event, report)
        # Dict-form Locations the galaxy labels dispatch: the cluster value,
        # description and meta fields are read the same way - a 2.0 only case,
        # as the dict-form geolocation object test states.
        self.assertEqual(self.parser.errors, {})
        country, region = event.galaxies
        self.assertIsInstance(location1, dict)
        cluster = country.clusters[0]
        self._assert_multiple_equal(country.type, cluster.type, 'country')
        self.assertEqual(country.name, 'Country')
        self.assertEqual(cluster.value, location1['name'])
        self.assertEqual(cluster.description, location1['description'])
        self.assertTrue(cluster.meta)
        for field, value in cluster.meta.items():
            self.assertEqual(value, location1[f'x_misp_{field}'])
        self.assertIsInstance(location2, dict)
        cluster = region.clusters[0]
        self._assert_multiple_equal(region.type, cluster.type, 'region')
        self.assertEqual(region.name, 'Regions UN M49')
        self.assertEqual(cluster.value, f"154 - {location2['name']}")
        self.assertEqual(cluster.description, location2['description'])
        self.assertEqual(
            cluster.meta['subregion'], location2['x_misp_subregion']
        )
        tag_names = {tag.name for tag in event.tags}
        for galaxy in (country, region):
            cluster = galaxy.clusters[0]
            self.assertIn(
                f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names
            )

    def test_stix20_bundle_with_dict_form_malware_analysis_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_dict_form_malware_analysis_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, malware_analysis = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        # A Malware Analysis in a STIX 2.0 Bundle is a plain dict too - a 2.0
        # only case, as the dict-form geolocation object test states.
        self.assertEqual(self.parser.errors, {})
        self._check_dict_form_malware_analysis_object(
            misp_object, malware_analysis
        )

    def test_stix20_bundle_with_dict_form_objects(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_dict_form_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator, note, opinion, event_report = bundle.objects
        self._check_misp_event_features(event, report)
        self.assertEqual(self.parser.errors, {})
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self._check_dict_form_analyst_note(attribute.notes[0], note)
        self._check_dict_form_analyst_opinion(attribute.opinions[0], opinion)
        misp_event_report = event.event_reports[0]
        self.assertEqual(
            misp_event_report.uuid, event_report['id'].split('--')[1]
        )
        self.assertEqual(misp_event_report.name, event_report['abstract'])
        self.assertEqual(misp_event_report.content, event_report['content'])

    def test_stix20_bundle_with_duplicate_object_ids(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_duplicate_object_ids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, shadowed, indicator = bundle.objects
        self._check_misp_event_features(event, report)
        # Last occurrence wins: the first Indicator sharing the id is gone.
        self.assertEqual(len(event.attributes), 1)
        attribute = event.attributes[0]
        self.assertEqual(attribute.uuid, indicator.id.split('--')[1])
        self.assertEqual(attribute.value, 'circl.lu')
        self._check_duplicate_object_id_warning(
            shadowed.id, self.parser.warnings
        )

    def test_stix20_bundle_with_event_report(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_event_report()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, report, attack_pattern, ip_indicator, observed_data,
         domain_indicator, report_object, *_) = bundle.objects
        self._check_misp_event_features(event, report)
        ip_address, attachment = event.attributes
        domain_ip = event.objects[0]
        self.assertEqual(ip_address.uuid, ip_indicator.id.split('--')[1])
        self.assertEqual(
            attack_pattern.id.split('--')[1],
            ip_address.galaxies[0].clusters[0].uuid
        )
        self.assertEqual(attachment.uuid, observed_data.id.split('--')[1])
        self.assertEqual(domain_ip.uuid, domain_indicator.id.split('--')[1])
        event_report = event.event_reports[0]
        self.assertEqual(event_report.uuid, report_object.id.split('--')[1])
        self.assertEqual(event_report.timestamp, report_object.modified)
        self.assertEqual(event_report.content, report_object.x_misp_content)
        self.assertEqual(event_report.name, report_object.x_misp_name)

    def test_stix20_bundle_with_invalid_uuids(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_invalid_uuids()
        report, ap1, coa1, indicator1 = bundle.objects[1:5]
        ap2, observed_data, custom, coa2, indicator2, vuln = bundle.objects[8:14]
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        report_uuid = self._extract_uuid(report.id)
        self.assertEqual(
            self.parser.misp_event.uuid, uuid5(UUIDv4, report_uuid)
        )
        self.assertIn(
            f'Original UUID was: {report_uuid}',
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
        ap, asn, btc, coa, ip_port, vulnerability = self.parser.misp_event.objects
        ap_uuid = self._extract_uuid(ap2.id)
        self.assertEqual(ap.uuid, uuid5(UUIDv4, ap_uuid))
        self.assertIn(f'Original UUID was: {ap_uuid}', ap.comment)
        asn_uuid = self._extract_uuid(observed_data.id)
        self.assertEqual(asn.uuid, uuid5(UUIDv4, asn_uuid))
        self.assertIn(f'Original UUID was: {asn_uuid}', asn.comment)
        btc_uuid = self._extract_uuid(custom.id)
        self.assertEqual(btc.uuid, uuid5(UUIDv4, btc_uuid))
        self.assertIn(f'Original UUID was: {btc_uuid}', btc.comment)
        for misp_attribute, custom_attribute in zip(btc.attributes, custom.x_misp_attributes):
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
            ip_port.references[0].referenced_uuid
        )
        self.assertIn(f'Original UUID was: {coa_uuid}', coa.comment)
        indicator2_uuid = self._extract_uuid(indicator2.id)
        self._assert_multiple_equal(
            ip_port.uuid,
            uuid5(UUIDv4, indicator2_uuid),
            ap.references[0].referenced_uuid,
            asn.references[0].referenced_uuid,
            btc.references[0].referenced_uuid,
            vulnerability.references[0].referenced_uuid
        )
        self.assertIn(f'Original UUID was: {indicator2_uuid}', ip_port.comment)
        vulnerability_uuid = self._extract_uuid(vuln.id)
        self.assertEqual(
            vulnerability.uuid,
            uuid5(UUIDv4, vulnerability_uuid),
            coa.references[0].referenced_uuid
        )
        self.assertIn(f'Original UUID was: {vulnerability_uuid}', vulnerability.comment)

    def test_stix20_bundle_with_merged_indicator_on_different_values(self):
        # The Observed Data wins the merge, as it does for the content this
        # was built for, but what only the Indicator carried is now named.
        bundle = TestInternalSTIX20Bundles.get_bundle_with_merged_indicator_on_different_values()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, _ = bundle.objects
        attribute = self._check_misp_event_features(event, report)[0]
        record_uuid = indicator.id.split('--')[1]
        self.assertEqual(len(event.attributes), 1)
        self.assertEqual(attribute.uuid, record_uuid)
        self.assertEqual(attribute.value, 'circl.lu')
        self._check_merged_indicator_warning(
            record_uuid, (indicator.id, observed_data.id),
            ('misp-project.org',), self.parser.warnings
        )

    def test_stix20_bundle_with_merged_indicator_on_matching_values(self):
        # The 2 renderings a MISP record exports say the same thing, so the
        # merge restoring that record takes nothing away.
        bundle = TestInternalSTIX20Bundles.get_bundle_with_domain_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self.assertEqual(len(event.attributes), 1)
        self.assertEqual(event.attributes[0].value, 'circl.lu')
        self._check_merged_indicator_warning_absence(self.parser.warnings)

    def test_stix20_bundle_with_merged_indicator_on_narrowed_value(self):
        # A value the Observed Data narrows is a value the merge takes away,
        # so the comparison cannot settle for the pattern being contained.
        bundle = TestInternalSTIX20Bundles.get_bundle_with_merged_indicator_on_narrowed_value()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, _, observed_data, indicator, _ = bundle.objects
        self.assertEqual(len(event.attributes), 1)
        self.assertEqual(event.attributes[0].value, 'www.circl.lu')
        self._check_merged_indicator_warning(
            indicator.id.split('--')[1], (indicator.id, observed_data.id),
            ('circl.lu',), self.parser.warnings
        )

    def test_stix20_bundle_with_merged_indicator_without_stix_pattern(self):
        # No comparison to run: the whole pattern goes with the merge.
        bundle = TestInternalSTIX20Bundles.get_bundle_with_merged_indicator_without_stix_pattern()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, _, observed_data, indicator, _ = bundle.objects
        self.assertEqual(len(event.attributes), 1)
        self.assertEqual(event.attributes[0].value, 'circl.lu')
        self._check_merged_indicator_warning(
            indicator.id.split('--')[1], (indicator.id, observed_data.id),
            (indicator.pattern,), self.parser.warnings
        )

    def test_stix20_bundle_with_multiple_reports_as_multiple_events(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_multiple_reports()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        (_, grouping1, od1, od2, indicator1, _, grouping2, indicator2,
         indicator3, malware, relation1, relation2) = bundle.objects
        self._check_events_from_bundle_with_multiple_reports(
            grouping1, od1, od2, indicator1, grouping2, indicator2,
            indicator3, malware, relation1, relation2
        )

    def test_stix20_bundle_with_multiple_reports_as_single_event(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_multiple_reports()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(single_event = True)
        _, _, od1, od2, indicator1, _, _, indicator2, indicator3, malware, relation1, relation2 = bundle.objects
        self._check_single_event_from_bundle_with_multiple_reports(
            (od1, od2, indicator1, indicator2, indicator3, malware, relation1, relation2),
            bundle.id
        )

    def test_stix20_bundle_with_no_report(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_no_report()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        _, od1, indicator1, _, od2, indicator2, indicator3, malware, relation1, relation2 = bundle.objects
        self._check_event_from_bundle_with_no_report(
            (od1, indicator1, od2, indicator2, indicator3, malware, relation1, relation2),
            bundle.id
        )

    def test_stix20_bundle_with_sightings(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_sightings()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, identity1, identity2, identity3, identity4, report, *stix_objects = bundle.objects
        identities = (identity1, identity2, identity3, identity4)
        self.assertEqual(event.uuid, report.id.split('--')[1])
        self.assertEqual(len(event.attributes), 2)
        AS, domain  = event.attributes
        observed_data, sighting1, sighting2, opinion1, opinion2, indicator, sighting3, opinion3, sighting4, opinion4 = stix_objects
        self.assertEqual(AS.uuid, observed_data.id.split('--')[1])
        self.assertEqual(len(AS.sightings), 4)
        stix_objects = (sighting1, sighting2, opinion1, opinion2)
        for sighting, stix_object, identity in zip(AS.sightings, stix_objects, identities):
            self.assertEqual(sighting.date_sighting, self._timestamp_from_datetime(stix_object.modified))
            self.assertEqual(sighting.type, '0' if stix_object.type == 'sighting' else '1')
            self.assertEqual(sighting.Organisation['uuid'], identity.id.split('--')[1])
            self.assertEqual(sighting.Organisation['name'], identity.name)
        self.assertEqual(AS.sightings[0].source, sighting1.x_misp_source)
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

    def test_stix20_bundle_with_sightings_missing_identities(self):
        # The sightings are parsed once every object is: a sighting whose
        # organisation the bundle does not carry costs at most itself, never
        # the rest of the document
        bundle = TestInternalSTIX20Bundles.get_bundle_with_sightings_missing_identities()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, identity1, identity2, identity4, report, *stix_objects = bundle.objects
        self.assertEqual(event.uuid, report.id.split('--')[1])
        self.assertEqual(len(event.attributes), 2)
        AS, domain = event.attributes
        observed_data, sighting1, sighting2, opinion1, opinion2, indicator, sighting3, opinion3, sighting4, opinion4 = stix_objects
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
        # The Opinion keeps the organisation its author reference and its
        # author name, with a warning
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
        # The Sighting, and the Opinion with no author name, have no
        # organisation to give: each is dropped, with an error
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

    def test_stix20_bundle_with_sighting_opinion_author_ref_missing(self):
        # Parsed with the sightings, an Opinion naming its author with no
        # reference to the identity costs only itself
        bundle = TestInternalSTIX20Bundles.get_bundle_with_sighting_opinion_author_ref_missing()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(len(self.parser.misp_event.attributes), 2)
        AS, domain = self.parser.misp_event.attributes
        *_, sighting1, sighting2, opinion1, opinion2 = bundle.objects[:11]
        self.assertEqual(
            [sighting.date_sighting for sighting in AS.sightings],
            [
                self._timestamp_from_datetime(stix_object.modified)
                for stix_object in (sighting1, sighting2, opinion1)
            ]
        )
        self.assertEqual(len(domain.sightings), 4)
        self.assertEqual(len(self._reports_matching(self.parser.errors, opinion2.id)), 1)

    def test_stix20_bundle_with_single_report(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_single_report()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        _, grouping, od1, indicator1, _, od2, indicator2, indicator3, malware, relation1, relation2 = bundle.objects
        self._check_event_from_bundle_with_single_report(
            (grouping, od1, indicator1, od2, indicator2, indicator3, malware, relation1, relation2)
        )

    ############################################################################
    #                        MISP GALAXIES IMPORT TESTS                        #
    ############################################################################

    def test_stix20_bundle_with_attack_pattern_galaxy(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_attack_pattern_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, attack_pattern = bundle.objects
        self._check_misp_event_features(event, report)
        galaxy = event.galaxies[0]
        self._check_attack_pattern_galaxy(galaxy, attack_pattern)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(
            f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names
        )
        self._populate_galaxy_documentation(
            galaxy=event.galaxies[0], attack_pattern=attack_pattern
        )

    def test_stix20_bundle_with_course_of_action_galaxy(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_course_of_action_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, course_of_action = bundle.objects
        self._check_misp_event_features(event, report)
        galaxy = event.galaxies[0]
        self._check_course_of_action_galaxy(galaxy, course_of_action)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)
        self._populate_galaxy_documentation(
            galaxy=event.galaxies[0], course_of_action=course_of_action
        )

    def test_stix20_bundle_with_colliding_galaxy_cluster_uuids(self):
        # A cluster keeps only the part after `--` of the STIX id it comes
        # from, so 2 galaxy-mapped objects of different types sharing a uuid
        # part yield 2 clusters carrying one uuid: the collision is reported.
        bundle = TestInternalSTIX20Bundles.get_bundle_with_colliding_galaxy_cluster_uuids()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, _, malware, threat_actor = bundle.objects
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

    def test_stix20_bundle_with_colliding_custom_galaxy_cluster_uuid(self):
        # The custom galaxy path assigns the cluster uuid the same way, so a
        # Custom Galaxy Cluster collides with a galaxy Malware sharing its
        # uuid part just as 2 galaxy-mapped objects do.
        bundle = TestInternalSTIX20Bundles.get_bundle_with_colliding_custom_galaxy_cluster_uuid()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, _, malware, custom = bundle.objects
        record_uuid = malware.id.split('--')[1]
        clusters = [
            cluster for galaxy in event.galaxies
            for cluster in galaxy.clusters
        ]
        self.assertEqual(len(clusters), 2)
        for cluster in clusters:
            self.assertEqual(cluster.uuid, record_uuid)
        self._check_uuid_collision_warning(
            record_uuid, (malware.id, custom.id), self.parser.warnings
        )

    def test_stix20_bundle_with_custom_galaxy(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_custom_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, custom = bundle.objects
        self._check_misp_event_features(event, report)
        galaxy = event.galaxies[0]
        self._check_custom_galaxy(galaxy, custom)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)

    def test_stix20_bundle_with_custom_galaxy_as_tags(self):
        # A cluster of a galaxy type STIX has no object for gives the event a
        # tag, as a mapped one does, and no galaxy
        bundle = TestInternalSTIX20Bundles.get_bundle_with_custom_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(galaxies_as_tags=True)
        event = self.parser.misp_event
        self.assertEqual(event.galaxies, [])
        self.assertIn(
            'misp-galaxy:tea-matrix="Milk in tea"',
            {tag.name for tag in event.tags}
        )

    def test_stix20_bundle_with_custom_galaxy_on_attribute_and_object_as_tags(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_custom_galaxy_on_attribute_and_object()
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

    def test_stix20_bundle_with_threat_actor_galaxy_carrying_its_tag_by_uuid(self):
        # A cluster an instance made is tagged by its uuid: its object
        # carries that tag, which names it where its value would not
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag(bundle, tag_name)

    def test_stix20_bundle_with_custom_galaxy_carrying_its_tag_by_uuid(self):
        tag_name = 'misp-galaxy:tea-matrix="24430dc6-9c27-4b3c-a5e7-6dda478fffa0"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_custom_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag(bundle, tag_name)

    def test_stix20_bundle_with_threat_actor_galaxy_carrying_its_tag_by_value(self):
        # A cluster MISP ships is tagged by its value: the carried tag is kept
        # on the cluster all the same, so the next export carries it again
        tag_name = 'misp-galaxy:threat-actor="Cutting Kitten"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag(bundle, tag_name)

    def test_stix20_bundle_with_custom_galaxy_carrying_its_tag_by_value(self):
        tag_name = 'misp-galaxy:tea-matrix="Milk in tea"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_custom_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag(bundle, tag_name)

    def test_stix20_bundle_with_threat_actor_galaxy_carrying_no_tag(self):
        # No tag carried: the records are tagged by the cluster value, which
        # the cluster does not keep as its own tag
        self._check_cluster_tag(
            TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(),
            'misp-galaxy:threat-actor="Cutting Kitten"', kept=False
        )

    def test_stix20_bundle_with_custom_galaxy_carrying_no_tag(self):
        self._check_cluster_tag(
            TestInternalSTIX20Bundles.get_bundle_with_custom_galaxy_on_attribute_and_object(),
            'misp-galaxy:tea-matrix="Milk in tea"', kept=False
        )

    def test_stix20_bundle_with_galaxy_carrying_a_tag_value_a_tag_cannot_carry(self):
        # The carried value goes through the tag builder like any other: what
        # a tag cannot carry has the tag name the cluster by its uuid
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            f'misp-galaxy:threat-actor="{SMUGGLING_TAG_VALUE}"'
        )
        self._check_cluster_tag(bundle, tag_name)
        self._check_cluster_tag_by_uuid_warning(
            SMUGGLING_TAG_VALUE, '11e17436-6ede-4733-8547-4ce0254ea19e',
            self.parser.warnings
        )

    def test_stix20_bundle_with_threat_actor_galaxy_carrying_its_tag_by_uuid_as_tags(self):
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_as_tags(bundle, tag_name)

    def test_stix20_bundle_with_custom_galaxy_carrying_its_tag_by_uuid_as_tags(self):
        tag_name = 'misp-galaxy:tea-matrix="24430dc6-9c27-4b3c-a5e7-6dda478fffa0"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_custom_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_as_tags(bundle, tag_name)

    def test_stix20_bundle_with_galaxy_carrying_a_tag_value_a_tag_cannot_carry_as_tags(self):
        # No cluster to keep the tag in step with: the carried value is
        # cleaned, as a guessed one is
        bundle = TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            f'misp-galaxy:threat-actor="{SMUGGLING_TAG_VALUE}"'
        )
        self._check_cluster_tag_as_tags(
            bundle, f'misp-galaxy:threat-actor="{SANITISED_TAG_VALUE}"'
        )
        self._check_sanitised_tag_warning(
            SMUGGLING_TAG_VALUE, SANITISED_TAG_VALUE, self.parser.warnings
        )

    def test_stix20_bundle_with_tool_galaxy_carrying_its_tag_as_tags(self):
        # The tag of a cluster MISP ships names it by its value, which the
        # STIX name alone does not hold for a `mitre-*` type
        tag_name = 'misp-galaxy:mitre-tool="cmd - S0106"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_tool_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_as_tags(bundle, tag_name)

    def test_stix20_bundle_with_threat_actor_galaxy_carrying_its_tag_out_of_meta(self):
        # The carried tag is the cluster's own tag, not one of its meta labels
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        for cluster in self._check_cluster_tag(bundle, tag_name):
            self.assertNotIn('labels', cluster.meta)

    def test_stix20_bundle_with_malware_galaxy_carrying_its_tag_out_of_meta(self):
        tag_name = 'misp-galaxy:mitre-malware="b8eb28e4-48a6-40ae-951a-328714f75eda"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_malware_galaxy_on_attribute_and_object(
            tag_name
        )
        for cluster in self._check_cluster_tag(bundle, tag_name):
            self.assertNotIn('labels', cluster.meta)

    def test_stix20_bundle_with_tool_galaxy_carrying_its_tag_out_of_meta(self):
        tag_name = 'misp-galaxy:mitre-tool="bba595da-b73a-4354-aa6c-224d4de7cb4e"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_tool_galaxy_on_attribute_and_object(
            tag_name
        )
        for cluster in self._check_cluster_tag(bundle, tag_name):
            self.assertNotIn('labels', cluster.meta)

    def test_stix20_bundle_with_galaxy_carrying_a_tag_of_another_galaxy(self):
        # Only the label of the cluster's own galaxy type carries its tag:
        # another one is a meta label, as any other label is
        label = 'misp-galaxy:mitre-intrusion-set="APT16 - G0023"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            label
        )
        clusters = self._check_cluster_tag(
            bundle, 'misp-galaxy:threat-actor="Cutting Kitten"', kept=False
        )
        for cluster in clusters:
            self.assertEqual(cluster.meta['labels'], [label])

    def test_stix20_bundle_with_galaxy_carrying_a_tag_of_another_galaxy_as_tags(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            'misp-galaxy:mitre-intrusion-set="APT16 - G0023"'
        )
        self._check_cluster_tag_as_tags(
            bundle, 'misp-galaxy:threat-actor="Cutting Kitten"'
        )

    def test_stix20_bundle_with_galaxy_carrying_an_empty_tag(self):
        # An empty value slot carries no tag: the cluster value names the
        # cluster, as when no tag was carried, and nothing is reported. The
        # label is still that of the cluster's own galaxy, so no meta label.
        bundle = TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            'misp-galaxy:threat-actor=""'
        )
        clusters = self._check_cluster_tag(
            bundle, 'misp-galaxy:threat-actor="Cutting Kitten"', kept=False
        )
        for cluster in clusters:
            self.assertNotIn('labels', cluster.meta)
        self.assertEqual(dict(self.parser.warnings), {})

    def test_stix20_bundle_with_galaxy_carrying_an_empty_tag_as_tags(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            'misp-galaxy:threat-actor=""'
        )
        self._check_cluster_tag_as_tags(
            bundle, 'misp-galaxy:threat-actor="Cutting Kitten"'
        )
        self.assertEqual(dict(self.parser.warnings), {})

    def test_stix20_bundle_with_threat_actor_galaxy_on_the_event_too(self):
        # The Report lists the cluster, which says the event holds it only
        # while no record does: its label says it when a record does too
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_on_the_event_too(bundle, tag_name)

    def test_stix20_bundle_with_custom_galaxy_on_the_event_too(self):
        tag_name = 'misp-galaxy:tea-matrix="24430dc6-9c27-4b3c-a5e7-6dda478fffa0"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_custom_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_on_the_event_too(bundle, tag_name)

    def test_stix20_bundle_with_threat_actor_galaxy_carrying_no_tag_on_the_event_too(self):
        # No tag carried: the label names the cluster by its value, as the
        # tag built for the records does
        self._check_cluster_tag_on_the_event_too(
            TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(),
            'misp-galaxy:threat-actor="Cutting Kitten"', kept=False
        )

    def test_stix20_bundle_with_threat_actor_galaxy_on_the_event_too_as_tags(self):
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_on_the_event_too_as_tags(bundle, tag_name)

    def test_stix20_bundle_with_custom_galaxy_on_the_event_too_as_tags(self):
        tag_name = 'misp-galaxy:tea-matrix="24430dc6-9c27-4b3c-a5e7-6dda478fffa0"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_custom_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_cluster_tag_on_the_event_too_as_tags(bundle, tag_name)

    def test_stix20_bundle_with_event_label_naming_no_cluster(self):
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_event_label_naming_no_cluster(
            bundle, 'misp-galaxy:threat-actor="Charming Kitten"', tag_name
        )

    def test_stix20_bundle_with_legacy_event_label_naming_no_cluster(self):
        tag_name = 'misp-galaxy:threat-actor="11e17436-6ede-4733-8547-4ce0254ea19e"'
        bundle = TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy_on_attribute_and_object(
            tag_name
        )
        self._check_event_label_naming_no_cluster(
            bundle, 'misp-galaxy:stix-2.0-tool="Bar"', tag_name,
            event_tag='misp-galaxy:stix-tool="Bar"'
        )

    def test_stix20_cluster_tag_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_cluster_tag_round_trip(MISPtoSTIX20Parser)

    def test_stix20_cluster_tag_round_trip_as_tags(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_cluster_tag_round_trip_as_tags(MISPtoSTIX20Parser)

    def test_stix20_legacy_cluster_tag_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_legacy_cluster_tag_round_trip(MISPtoSTIX20Parser)

    def test_stix20_legacy_cluster_tag_round_trip_as_tags(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_legacy_cluster_tag_round_trip(
            MISPtoSTIX20Parser, galaxies_as_tags=True
        )

    def test_stix20_record_cluster_tagged_as_the_producer(self):
        # The event's producer tag is no Report or Grouping label: a
        # cluster tagged the same way stays on the record that holds it
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_record_cluster_tagged_as_the_producer(MISPtoSTIX20Parser)

    def test_stix20_reused_parser_does_not_leak_galaxy_clusters(self):
        # `_reset_bundle_state()` must clear `_clusters`/`_galaxies` so a parser
        # reused across documents does not carry one bundle's galaxy into the
        # event built from another. Bundle B reuses bundle A's cluster UUID
        # (cluster UUIDs are public) but defines its own value, so B's event must
        # show B's value - under the leak it silently inherits A's.
        from stix2.parsing import dict_to_stix2
        from misp_stix_converter import InternalSTIX2toMISPParser
        bundle_a = TestInternalSTIX20Bundles.get_bundle_with_custom_galaxy()
        b_dict = json.loads(bundle_a.serialize())
        b_dict['id'] = 'bundle--5b8e0f9a-0000-4000-8000-0000000000b0'
        for stix_object in b_dict['objects']:
            if stix_object['type'] == 'report':
                stix_object['id'] = 'report--5b8e0f9a-0000-4000-8000-0000000000b1'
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

    def test_stix20_reused_parser_does_not_resolve_undefined_galaxy_cluster(self):
        # The galaxy cluster SDOs the parser loads must go the same way as the
        # clusters built from them: bundle B *referencing* a cluster id it never
        # defines must resolve against nothing, not against the object bundle A
        # loaded under that id. Otherwise B's event silently shows A's cluster
        # and B's dangling reference is never reported.
        from stix2.parsing import dict_to_stix2
        from misp_stix_converter import InternalSTIX2toMISPParser
        bundle_a = TestInternalSTIX20Bundles.get_bundle_with_custom_galaxy()
        cluster_value = bundle_a.objects[-1].x_misp_value
        b_dict = json.loads(bundle_a.serialize())
        b_dict['id'] = 'bundle--5b8e0f9a-0000-4000-8000-0000000000c0'
        b_dict['objects'] = [
            stix_object for stix_object in b_dict['objects']
            if stix_object['type'] != 'x-misp-galaxy-cluster'
        ]
        for stix_object in b_dict['objects']:
            if stix_object['type'] == 'report':
                stix_object['id'] = 'report--5b8e0f9a-0000-4000-8000-0000000000c1'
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

    def test_stix20_reused_parser_does_not_leak_indicator_references(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_reused_parser_does_not_leak_indicator_references(
            MISPtoSTIX20Parser
        )

    def test_stix20_bundle_with_stix_galaxy(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_stix_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, stix_galaxy = bundle.objects
        self._check_misp_event_features(event, report)
        galaxy = event.galaxies[0]
        cluster = galaxy.clusters[0]
        self._check_shipped_galaxy(galaxy, 'stix-malware')
        self.assertEqual(cluster.type, 'stix-malware')
        self.assertEqual(cluster.uuid, stix_galaxy.id.split('--')[1])
        self.assertEqual(cluster.meta['spec_version'], '2.0')
        self.assertEqual(cluster.value, stix_galaxy.x_misp_value)
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:stix-malware="{cluster.uuid}"', tag_names)
        self.assertNotIn(f'misp-galaxy:stix-malware="{cluster.value}"', tag_names)

    def test_stix20_bundle_with_legacy_acs_marking_galaxies(self):
        self._check_bundle_with_legacy_acs_marking_galaxies(
            TestInternalSTIX20Bundles.get_bundle_with_legacy_acs_marking_galaxies()
        )

    def test_stix20_stix_galaxies_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        # Clusters of STIX 2.1 objects, through the STIX 2.0 export
        self._check_stix_galaxies_round_trip(
            MISPtoSTIX20Parser, *self._stix_galaxy_events('2.1')
        )

    def test_stix20_legacy_galaxies_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_legacy_galaxies_round_trip(MISPtoSTIX20Parser)

    def test_stix20_legacy_galaxies_round_trip_as_tags(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_legacy_galaxies_round_trip_as_tags(MISPtoSTIX20Parser)

    def test_stix20_carried_galaxy_uuid_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_carried_galaxy_uuid_round_trip(MISPtoSTIX20Parser)

    def test_stix20_ignored_galaxy_uuid(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._check_ignored_galaxy_uuid(MISPtoSTIX20Parser)

    def test_stix20_bundle_with_galaxy_embedded_in_attribute(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_galaxy_embedded_in_attribute()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, attack_pattern, course_of_action, _, malware, _, _ = bundle.objects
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
        event_tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', event_tag_names)

    def test_stix20_bundle_with_intrusion_set_galaxy(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_intrusion_set_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, intrusion_set = bundle.objects
        self._check_misp_event_features(event, report)
        galaxy = event.galaxies[0]
        self._check_intrusion_set_galaxy(galaxy, intrusion_set)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)
        self._populate_galaxy_documentation(
            galaxy=event.galaxies[0], intrusion_set=intrusion_set
        )

    def test_stix20_bundle_with_malformed_galaxy_labels(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_malformed_galaxy_labels(
            ['misp:galaxy-type="mitre-malware"']
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, malware = bundle.objects
        self._check_misp_event_features(event, report)
        # The galaxy is the one the type label names, name label or not.
        self._check_malware_galaxy(event.galaxies[0], malware)
        self._check_galaxy_without_name_label(malware, self.parser.warnings)

    def test_stix20_bundle_with_metacharacters_in_galaxy_cluster_value(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_metacharacters_in_galaxy_name()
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

    def test_stix20_bundle_with_metacharacters_in_galaxy_name_as_tags(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_metacharacters_in_galaxy_name()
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

    def test_stix20_bundle_with_metacharacters_in_galaxy_type_as_tags(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_metacharacters_in_galaxy_type()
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

    def test_stix20_bundle_with_unusable_galaxy_type(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_unusable_galaxy_type()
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

    def test_stix20_bundle_with_malformed_galaxy_labels_as_tags(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_malformed_galaxy_labels(
            ['misp:galaxy-type="mitre-malware"']
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle(galaxies_as_tags=True)
        event = self.parser.misp_event
        malware = bundle.objects[-1]
        self.assertIn(
            f'misp-galaxy:mitre-malware="{malware.name}"',
            {tag.name for tag in event.tags}
        )

    def test_stix20_bundle_with_undefined_galaxy_labels(self):
        bundles = TestInternalSTIX20Bundles
        for labels in (['misp:galaxy-name="Malware"'],
                       ['misp:galaxy-type=""']):
            with self.subTest(labels=labels):
                self.setUp()
                bundle = bundles.get_bundle_with_malformed_galaxy_labels(labels)
                self.parser.load_stix_bundle(bundle)
                self.parser.parse_stix_bundle()
                self._check_galaxy_with_undefined_labels(
                    self.parser.misp_event, bundle.objects[-1],
                    self.parser.errors
                )

    def test_stix20_bundle_with_malware_galaxy(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_malware_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, malware = bundle.objects
        self._check_misp_event_features(event, report)
        galaxy = event.galaxies[0]
        self._check_malware_galaxy(galaxy, malware)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)
        self._populate_galaxy_documentation(
            galaxy=event.galaxies[0], malware=malware
        )

    def test_stix20_bundle_with_sector_galaxy(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_sector_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, identity = bundle.objects
        self._check_misp_event_features(event, report)
        galaxy = event.galaxies[0]
        self._check_sector_galaxy(galaxy, identity)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)
        self._populate_galaxy_documentation(
            galaxy=event.galaxies[0], identity=identity
        )

    def test_stix20_bundle_with_threat_actor_galaxy(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_threat_actor_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, threat_actor = bundle.objects
        self._check_misp_event_features(event, report)
        galaxy = event.galaxies[0]
        self._check_threat_actor_galaxy(galaxy, threat_actor)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)
        self._populate_galaxy_documentation(
            galaxy=event.galaxies[0], threat_actor=threat_actor
        )

    def test_stix20_bundle_with_tool_galaxy(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_tool_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, tool = bundle.objects
        self._check_misp_event_features(event, report)
        galaxy = event.galaxies[0]
        self._check_tool_galaxy(galaxy, tool)
        cluster = galaxy.clusters[0]
        tag_names = {tag.name for tag in event.tags}
        self.assertIn(f'misp-galaxy:{cluster.type}="{cluster.value}"', tag_names)
        self._populate_galaxy_documentation(
            galaxy=event.galaxies[0], tool=tool
        )

    def test_stix20_bundle_with_vulnerability_galaxy(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_vulnerability_galaxy()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, vulnerability = bundle.objects
        self._check_misp_event_features(event, report)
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

    def test_stix20_bundle_with_account_indicator_objects(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_account_indicator_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, gitlab_indicator, telegram_indicator = bundle.objects
        gitlab, telegram = self._check_misp_event_features(event, report)
        gitlab_pattern = self._check_indicator_object(gitlab, gitlab_indicator)
        self._check_gitlab_user_indicator_object(gitlab.attributes, gitlab_pattern)
        self._populate_documentation(
            misp_object=json.loads(gitlab.to_json()), indicator=gitlab_indicator
        )
        telegram_pattern = self._check_indicator_object(telegram, telegram_indicator)
        self._check_telegram_account_indicator_object(telegram.attributes, telegram_pattern)
        self._populate_documentation(
            misp_object=json.loads(telegram.to_json()), indicator=telegram_indicator
        )

    def test_stix20_bundle_with_account_observable_objects(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_account_observable_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, gitlab_od, gitlab_ind, gitlab_rel, telegram_od, telegram_ind, telegram_rel = bundle.objects
        gitlab, telegram = self._check_misp_event_features(event, report)
        gitlab_observable = self._check_observed_data_object(gitlab, gitlab_od)['0']
        gitlab_pattern = self._get_compiled_pattern(gitlab_ind)
        self._check_gitlab_user_observable_object(gitlab.attributes, gitlab_observable, gitlab_pattern)
        self._populate_documentation(
            misp_object=json.loads(gitlab.to_json()),
            observed_data=[gitlab_od, gitlab_ind, gitlab_rel]
        )
        telegram_observable = self._check_observed_data_object(telegram, telegram_od)['0']
        telegram_pattern = self._get_compiled_pattern(telegram_ind)
        self._check_telegram_account_observable_object(telegram.attributes, telegram_observable, telegram_pattern)
        self._populate_documentation(
            misp_object=json.loads(telegram.to_json()),
            observed_data=[telegram_od, telegram_ind, telegram_rel]
        )

    def test_stix20_bundle_with_account_with_attachment_indicator_objects(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_account_with_attachment_indicator_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, facebook_i, github_i, parler_i, reddit_i, twitter_i, user_i = bundle.objects
        facebook, github, parler, reddit, twitter, user_account = self._check_misp_event_features(event, report)
        facebook_pattern = self._check_indicator_object(facebook, facebook_i)
        self._check_facebook_account_indicator_object(facebook.attributes, facebook_pattern)
        self._populate_documentation(
            misp_object=json.loads(facebook.to_json()), indicator=facebook_i
        )
        github_pattern = self._check_indicator_object(github, github_i)
        self._check_github_user_indicator_object(github.attributes, github_pattern)
        self._populate_documentation(
            misp_object=json.loads(github.to_json()), indicator=github_i
        )
        parler_pattern = self._check_indicator_object(parler, parler_i)
        self._check_parler_account_indicator_object(parler.attributes, parler_pattern)
        self._populate_documentation(
            misp_object=json.loads(parler.to_json()), indicator=parler_i
        )
        reddit_pattern = self._check_indicator_object(reddit, reddit_i)
        self._check_reddit_account_indicator_object(reddit.attributes, reddit_pattern)
        self._populate_documentation(
            misp_object=json.loads(reddit.to_json()), indicator=reddit_i
        )
        twitter_pattern = self._check_indicator_object(twitter, twitter_i)
        self._check_twitter_account_indicator_object(twitter.attributes, twitter_pattern)
        self._populate_documentation(
            misp_object=json.loads(twitter.to_json()), indicator=twitter_i
        )
        user_account_pattern = self._check_indicator_object(user_account, user_i)
        (account_p, display_p, user_id_p, account_login, last_changed_p, groups1, groups2,
         gid, home_dir_p, password_p, *user_avatar_p) = user_account_pattern[1:-1].split(' AND ')
        (account_a, display_a, user_id_a, username, last_changed_a, group1, group2,
         group_id, home_dir_a, password_a, user_avatar) = user_account.attributes
        self._check_user_account_indicator_object(
            (
                account_a, display_a, password_a, user_id_a, username, last_changed_a,
                group1, group2, group_id, home_dir_a, user_avatar
            ),
            (
                account_p, display_p, password_p, user_id_p, account_login, last_changed_p,
                groups1, groups2, gid, home_dir_p, *user_avatar_p
            )
        )
        self._populate_documentation(
            misp_object=json.loads(user_account.to_json()), indicator=user_i
        )

    def test_stix20_bundle_with_account_with_attachment_observable_objects(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_account_with_attachment_observable_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        (_, report, fb_od, fb_ind, fb_rel, gh_od, gh_ind, gh_rel, par_od, par_ind, par_rel,
         red_od, red_ind, red_rel, tw_od, tw_ind, tw_rel, user_od, user_ind, user_rel) = bundle.objects
        facebook, github, parler, reddit, twitter, user_account = self._check_misp_event_features(event, report)
        facebook_observable = self._check_observed_data_object(facebook, fb_od)['0']
        fb_pattern = self._get_compiled_pattern(fb_ind)
        self._check_facebook_account_observable_object(facebook.attributes, facebook_observable, fb_pattern)
        self._populate_documentation(
            misp_object=json.loads(facebook.to_json()),
            observed_data=[fb_od, fb_ind, fb_rel]
        )
        github_observable = self._check_observed_data_object(github, gh_od)['0']
        gh_pattern = self._get_compiled_pattern(gh_ind)
        self._check_github_user_observable_object(github.attributes, github_observable, gh_pattern)
        self._populate_documentation(
            misp_object=json.loads(github.to_json()),
            observed_data=[gh_od, gh_ind, gh_rel]
        )
        parler_observable = self._check_observed_data_object(parler, par_od)['0']
        par_pattern = self._get_compiled_pattern(par_ind)
        self._check_parler_account_observable_object(parler.attributes, parler_observable, par_pattern)
        self._populate_documentation(
            misp_object=json.loads(parler.to_json()),
            observed_data=[par_od, par_ind, par_rel]
        )
        reddit_observable = self._check_observed_data_object(reddit, red_od)['0']
        red_pattern = self._get_compiled_pattern(red_ind)
        self._check_reddit_account_observable_object(reddit.attributes, reddit_observable, red_pattern)
        self._populate_documentation(
            misp_object=json.loads(reddit.to_json()),
            observed_data=[red_od, red_ind, red_rel]
        )
        twitter_observable = self._check_observed_data_object(twitter, tw_od)['0']
        tw_pattern = self._get_compiled_pattern(tw_ind)
        self._check_twitter_account_observable_object(twitter.attributes, twitter_observable, tw_pattern)
        self._populate_documentation(
            misp_object=json.loads(twitter.to_json()),
            observed_data=[tw_od, tw_ind, tw_rel]
        )
        user_account_observable = self._check_observed_data_object(user_account, user_od)['0']
        user_pattern = self._get_compiled_pattern(user_ind)
        username, account_type, display_name, user_id, last_changed, password, *attributes = user_account.attributes
        self._check_user_account_observable_object(
            user_account_observable, user_pattern,
            username, account_type, display_name, user_id, *attributes
        )
        self.assertEqual(password.type, 'text')
        self.assertEqual(password.object_relation, 'password')
        self.assertEqual(password.value, user_account_observable.x_misp_password)
        self.assertEqual(last_changed.type, 'datetime')
        self.assertEqual(last_changed.object_relation, 'password_last_changed')
        self.assertEqual(last_changed.value, user_account_observable.password_last_changed)
        self._populate_documentation(
            misp_object=json.loads(user_account.to_json()),
            observed_data=[user_od, user_ind, user_rel]
        )

    def test_stix20_bundle_with_and_in_account_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_account_indicator_objects(),
            'John Doe'
        )

    def test_stix20_bundle_with_and_in_account_with_attachment_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_account_with_attachment_indicator_objects(),
            'Reddit account of the OctoCat'
        )

    def test_stix20_bundle_with_and_in_asn_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_asn_indicator_object(),
            'AS name'
        )

    def test_stix20_bundle_with_and_in_domain_ip_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_domain_ip_indicator_object(),
            '149.13.33.14'
        )

    def test_stix20_bundle_with_and_in_email_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_email_indicator_object(),
            'Email test subject'
        )

    def test_stix20_bundle_with_and_in_file_indicator_object_value(self):
        # The name of an attachment, closing the group comparing it
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_file_indicator_object(),
            'non'
        )

    def test_stix20_bundle_with_and_in_http_request_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_http_request_indicator_object(),
            'Mozilla Firefox'
        )

    def test_stix20_bundle_with_and_in_image_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_image_indicator_object(),
            'STIX'
        )

    def test_stix20_bundle_with_and_in_ip_port_indicator_object_value(self):
        # The domain, closing the group comparing it
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_ip_port_indicator_object(),
            'circl.lu'
        )

    def test_stix20_bundle_with_and_in_lnk_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_lnk_indicator_object(),
            '/var/www/MISP/app/files/scripts/tmp'
        )

    def test_stix20_bundle_with_and_in_mutex_indicator_object_value(self):
        # The reader the objects with no reader of their own share
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_mutex_indicator_object(),
            'Test mutex on unix'
        )

    def test_stix20_bundle_with_and_in_netflow_indicator_object_value(self):
        # The source address, inside the group comparing it
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_netflow_indicator_object(),
            '1.2.3.4'
        )

    def test_stix20_bundle_with_and_in_network_connection_indicator_object_value(self):
        # The domain, closing the group comparing it
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_network_connection_indicator_object(),
            'circl.lu'
        )

    def test_stix20_bundle_with_and_in_pe_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_pe_indicator_object(),
            'PuTTy suite'
        )

    def test_stix20_bundle_with_and_in_process_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_process_indicator_object(),
            'TestProcess'
        )

    def test_stix20_bundle_with_and_in_registry_key_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_registry_key_indicator_object(),
            'RegistryName'
        )

    def test_stix20_bundle_with_and_in_registry_key_value_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_registry_key_value_indicator_object(),
            'RegistryName'
        )

    def test_stix20_bundle_with_and_in_user_account_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_account_with_attachment_indicator_objects(),
            'Code Monkey'
        )

    def test_stix20_bundle_with_and_in_x509_indicator_object_value(self):
        self._check_and_in_a_pattern_value(
            TestInternalSTIX20Bundles.get_bundle_with_x509_indicator_object(),
            'Issuer Name'
        )

    def test_stix20_bundle_with_android_app_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_android_app_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_android_app_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_android_app_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_android_app_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_object(misp_object, observed_data)['0']
        pattern = self._get_compiled_pattern(indicator)
        self._check_android_app_observable_object(misp_object.attributes, observable, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_asn_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_asn_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_asn_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_asn_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_asn_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_object(misp_object, observed_data)['0']
        pattern = self._get_compiled_pattern(indicator)
        self._check_asn_observable_object(misp_object.attributes, observable, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_attack_pattern_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_attack_pattern_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, attack_pattern = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        self._check_attack_pattern_object(misp_object, attack_pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            attack_pattern=attack_pattern
        )

    def test_stix20_bundle_with_attack_pattern_object_with_incomplete_reference(self):
        bundle = (
            TestInternalSTIX20Bundles
            .get_bundle_with_attack_pattern_object_with_incomplete_reference()
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(self.parser.errors, {})
        event = self.parser.misp_event
        _, report, attack_pattern = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        self._check_attack_pattern_object(misp_object, attack_pattern)

    def test_stix20_bundle_with_attack_pattern_object_with_references(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_attack_pattern_object_with_references()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(self.parser.errors, {})
        event = self.parser.misp_event
        _, report, attack_pattern = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        _, mitre_reference, other_reference = attack_pattern.external_references
        self._check_attack_pattern_object(
            misp_object, attack_pattern, mitre_reference, other_reference
        )

    def test_stix20_bundle_with_course_of_action_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_course_of_action_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, course_of_action = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        self._check_course_of_action_object(misp_object, course_of_action)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            course_of_action=course_of_action
        )

    def test_stix20_bundle_with_cpe_asset_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_cpe_asset_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_cpe_asset_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_cpe_asset_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_cpe_asset_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_object(misp_object, observed_data)['0']
        pattern = self._get_compiled_pattern(indicator)
        self._check_cpe_asset_observable_object(misp_object.attributes, observable, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_credential_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_credential_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        user_id, text_pattern, credential, *patterns = pattern[1:-1].split(' AND ')
        username, text, password, *attributes = misp_object.attributes
        self._check_credential_indicator_object(
            [username, password, text, *attributes],
            [user_id, credential, text_pattern, *patterns]
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_credential_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_credential_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_object(misp_object, observed_data)['0']
        pattern = self._get_compiled_pattern(indicator)
        password = self._check_credential_observable_object(
            misp_object.attributes, observable, pattern
        )
        self.assertEqual(password.type, 'text')
        self.assertEqual(password.object_relation, 'password')
        self.assertEqual(password.value, observable.x_misp_password)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_custom_object_with_injected_fields(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_custom_object_with_injected_fields()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, custom_object = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        self._check_custom_object_injected_fields(
            misp_object, custom_object, self.parser.warnings
        )

    def test_stix20_bundle_with_custom_object_with_invalid_name(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_custom_object_with_invalid_name()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, custom_object = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        self._check_custom_object_invalid_name(
            misp_object, custom_object, self.parser.warnings
        )

    def test_stix20_bundle_with_custom_object_name_traversing_out_of_the_templates(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp_dir:
            traversal = self._plant_template_definition(tmp_dir)
            bundle = TestInternalSTIX20Bundles.get_bundle_with_custom_object_with_invalid_name(
                traversal
            )
            self.parser.load_stix_bundle(bundle)
            self.parser.parse_stix_bundle()
            event = self.parser.misp_event
            _, report, custom_object = bundle.objects
            misp_object = self._check_misp_event_features(event, report)[0]
            self._check_custom_object_invalid_name(
                misp_object, custom_object, self.parser.warnings
            )

    def test_stix20_bundle_with_custom_objects(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_custom_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *custom_objects = bundle.objects
        misp_objects = self._check_misp_event_features(event, report)
        for misp_object, custom_object in zip(misp_objects, custom_objects):
            self._check_custom_object(misp_object, custom_object)

    def test_stix20_bundle_with_domain_ip_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_domain_ip_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_domain_ip_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_domain_ip_observable_objects(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_domain_ip_observable_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, od1, ind1, rel1, od2, ind2, _ = bundle.objects
        domain_ip1, domain_ip2 = self._check_misp_event_features(event, report)
        observables1 = self._check_observed_data_object(domain_ip1, od1)
        domain, hostname, port, ip = domain_ip1.attributes
        self.assertEqual(domain.type, 'domain')
        self.assertEqual(domain.object_relation, 'domain')
        self.assertEqual(domain.value, observables1['0'].value)
        self.assertTrue(domain.to_ids)
        self.assertEqual(hostname.type, 'hostname')
        self.assertEqual(hostname.object_relation, 'hostname')
        self.assertEqual(hostname.value, observables1['0'].x_misp_hostname)
        self.assertTrue(hostname.to_ids)
        self.assertEqual(ip.type, 'ip-dst')
        self.assertEqual(ip.object_relation, 'ip')
        self.assertEqual(ip.value, observables1['1'].value)
        self.assertTrue(ip.to_ids)
        self.assertEqual(port.type, 'port')
        self.assertEqual(port.object_relation, 'port')
        self.assertEqual(port.value, observables1['0'].x_misp_port)
        self.assertFalse(port.to_ids)
        self._populate_documentation(
            misp_object=json.loads(domain_ip1.to_json()),
            observed_data=[od1, ind1, rel1]
        )
        observables2 = self._check_observed_data_object(domain_ip2, od2)
        pattern = self._get_compiled_pattern(ind2)
        self._check_attributes_ids_flag('domain-name', pattern, *domain_ip2.attributes)
        domain1, ip1, ip2, domain2 = domain_ip2.attributes
        for attribute, index in zip((domain1, domain2), ('2', '3')):
            self.assertEqual(attribute.type,'domain')
            self.assertEqual(attribute.object_relation, 'domain')
            self.assertEqual(attribute.value, observables2[index].value)
        for attribute, index in zip((ip1, ip2), ('0', '1')):
            self.assertEqual(attribute.type, 'ip-dst')
            self.assertEqual(attribute.object_relation, 'ip')
            self.assertEqual(attribute.value, observables2[index].value)

    def test_stix20_bundle_with_email_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        _to, to_dn, cc1, cc1_dn, cc2, cc2_dn, bcc, bcc_dn, _from, from_dn, reply_to, subject, x_mailer, user_agent, boundary, message_id, *attachments = misp_object.attributes
        email_pattern = self._get_parsed_email_pattern(self._check_indicator_object(misp_object, indicator))
        self._check_email_indicator_object(
            (
                _to, to_dn, cc1, cc1_dn, cc2, cc2_dn, bcc, bcc_dn, _from, from_dn,
                message_id, reply_to, subject, x_mailer, user_agent, boundary,
                *attachments
            ),
            email_pattern, indicator.id
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_email_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_email_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        email = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_object(email, observed_data)
        pattern = self._get_compiled_pattern(indicator)
        message_id = self._check_email_observable_object(
            email.attributes, observables, pattern
        )
        self.assertEqual(message_id.type, 'email-message-id')
        self.assertEqual(message_id.object_relation, 'message-id')
        self.assertEqual(message_id.value, observables['0'].x_misp_message_id)
        self._populate_documentation(
            misp_object=json.loads(email.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def _check_bundle_with_email_observable_object_without_filename(
            self, bundle, attachment_type):
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, _, _ = bundle.objects
        email = self._check_misp_event_features(event, report)[0]
        self.assertEqual(email.name, 'email')
        *_, attachment1, attachment2 = email.attributes
        self.assertEqual(attachment1.type, attachment_type)
        self.assertEqual(attachment1.object_relation, 'attachment')
        self.assertEqual(attachment1.value, observed_data.objects['6'].name)
        self.assertEqual(attachment2.type, 'email-attachment')
        self.assertEqual(attachment2.object_relation, 'attachment')
        self.assertEqual(attachment2.value, observed_data.objects['7'].name)

    def test_stix20_bundle_with_email_observable_object_bare_content_disposition(self):
        self._check_bundle_with_email_observable_object_without_filename(
            TestInternalSTIX20Bundles.get_bundle_with_email_observable_object_bare_content_disposition(),
            'email-attachment'
        )

    def test_stix20_bundle_with_email_observable_object_without_content_disposition(self):
        self._check_bundle_with_email_observable_object_without_filename(
            TestInternalSTIX20Bundles.get_bundle_with_email_observable_object_without_content_disposition(),
            'attachment'
        )

    def test_stix20_bundle_with_employee_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_employee_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, identity = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        employee_type = self._check_employee_object(misp_object, identity)
        self.assertEqual(employee_type.value, identity.x_misp_employee_type)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), identity=identity
        )

    def test_stix20_bundle_with_employee_object_bare_contact_information(self):
        # A `contact_information` value with no `object_relation: value`
        # separator is kept whole, as a `contact_information` text attribute:
        # the sibling `_parse_identity_object_attributes` already tolerates
        # this shape by falling back to storing the raw string.
        from misp_stix_converter.tools import load_stix2_content
        identity_id = 'identity--a0c22599-9e58-4da4-96ac-7051603fa951'
        employee_id = 'identity--3f5a9e6c-1b2d-4c3e-8f9a-0b1c2d3e4f5a'
        report_id = 'report--6b1e2f3a-4c5d-4e6f-8a9b-0c1d2e3f4a5b'
        bundle = load_stix2_content(
            {
                'type': 'bundle',
                'id': 'bundle--f5e2c3d4-1a2b-4c3d-8e9f-0a1b2c3d4e5f',
                'spec_version': '2.0',
                'objects': [
                    {
                        'type': 'identity', 'id': identity_id,
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'CIRCL', 'identity_class': 'organization'
                    },
                    {
                        'type': 'report', 'id': report_id,
                        'created_by_ref': identity_id,
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'MISP-STIX-Converter test event',
                        'published': '2020-10-25T16:22:00Z',
                        'labels': [
                            'Threat-Report',
                            'misp:tool="MISP-STIX-Converter"'
                        ],
                        'object_refs': [employee_id]
                    },
                    {
                        'type': 'identity', 'id': employee_id,
                        'created_by_ref': identity_id,
                        'created': '2020-10-25T16:22:00.000Z',
                        'modified': '2020-10-25T16:22:00.000Z',
                        'name': 'John Doe', 'identity_class': 'individual',
                        'contact_information': 'jdoe@example.com',
                        'x_misp_employee_type': 'Human Resources',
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

    def test_stix20_bundle_with_file_and_pe_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_file_and_pe_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        file_object, pe_object, section_object = self._check_misp_event_features(event, report)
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

    def test_stix20_bundle_with_file_and_pe_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_file_and_pe_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        file_object, pe_object, section_object = self._check_misp_event_features(event, report)
        observable = self._check_observed_data_object(file_object, observed_data)['0']
        self.assertEqual(pe_object.name, 'pe')
        self.assertEqual(pe_object.timestamp, observed_data.modified)
        self.assertEqual(section_object.name, 'pe-section')
        self.assertEqual(section_object.timestamp, observed_data.modified)
        pattern = self._get_compiled_pattern(indicator)
        self._check_file_and_pe_observable_object(
            file_object.attributes, pe_object.attributes,
            section_object.attributes, observable, pattern
        )
        self._populate_documentation(
            misp_object=[
                json.loads(file_object.to_json()),
                json.loads(pe_object.to_json()),
                json.loads(section_object.to_json())
            ],
            observed_data=[observed_data, indicator, relationship],
            name='File object with a Windows PE binary extension',
            summary='File object with a Windows PE binary extension'
        )

    def test_stix20_bundle_with_file_and_pe_observable_object_with_unmapped_hashes(self):
        # A hash name outside the vocabulary is valid STIX: the file and its
        # PE section keep it beside their other hashes
        bundle = TestInternalSTIX20Bundles.get_bundle_with_file_and_pe_observable_object_with_unmapped_hashes()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        _, report, observed_data, *_ = bundle.objects
        file_object, pe_object, section = self._check_misp_event_features(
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

    def test_stix20_bundle_with_file_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_file_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._get_parsed_file_pattern(self._check_indicator_object(misp_object, indicator))
        self._check_file_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_file_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_file_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_object(misp_object, observed_data)
        pattern = self._get_compiled_pattern(indicator)
        creation_time, modification_time = self._check_file_observable_object(
            misp_object.attributes, observables, pattern
        )
        self.assertEqual(creation_time, observables['0'].created)
        self.assertEqual(modification_time, observables['0'].modified)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_artifact_payload_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_artifact_payload_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        self._check_indicator_object(misp_object, indicator)
        self._check_artifact_payload_indicator_object(
            misp_object.attributes, indicator
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_artifact_payload_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_artifact_payload_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_object(misp_object, observed_data)['0']
        self._check_artifact_payload_observable_object(
            misp_object.attributes, observed_data, observable, indicator
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_artifact_url_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_artifact_url_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        self._check_indicator_object(misp_object, indicator)
        self._check_artifact_url_indicator_object(
            misp_object.attributes, indicator
        )

    def test_stix20_bundle_with_artifact_url_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_artifact_url_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_object(misp_object, observed_data)['0']
        self._check_artifact_url_observable_object(
            misp_object.attributes, observed_data, observable, indicator
        )

    def test_stix20_bundle_with_directory_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_directory_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        self._check_indicator_object(misp_object, indicator)
        self._check_directory_indicator_object(misp_object.attributes, indicator)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_directory_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_directory_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_object(misp_object, observed_data)['0']
        self._check_directory_observable_object(
            misp_object.attributes, observed_data, observable, indicator
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_hashlookup_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_hashlookup_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        self._check_indicator_object(misp_object, indicator)
        self._check_hashlookup_indicator_object(misp_object.attributes, indicator)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_hashlookup_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_hashlookup_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_object(misp_object, observed_data)['0']
        self._check_hashlookup_observable_object(
            misp_object.attributes, observed_data, observable, indicator
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_legacy_hashlookup_property_names(self):
        # Bundles exported before the custom property name fold
        # carry `x_misp_KnownMalicious`-style names; the import mapping keeps
        # reading them into the same attributes as the folded spelling.
        for getter in ('indicator', 'observable'):
            attributes = self._import_object_attributes(
                getattr(
                    TestInternalSTIX20Bundles,
                    f'get_bundle_with_hashlookup_{getter}_object'
                )()
            )
            legacy_attributes = self._import_object_attributes(
                getattr(
                    TestInternalSTIX20Bundles,
                    f'get_bundle_with_legacy_hashlookup_{getter}_object'
                )()
            )
            self.assertEqual(legacy_attributes, attributes)

    def test_stix20_non_conforming_object_relations_round_trip(self):
        # CamelCase relations export as folded custom property names
        # (`KnownMalicious` -> `x_misp_knownmalicious`); the import mappings
        # restore the MISP spelling, on the observable and the pattern path.
        from misp_stix_converter import MISPtoSTIX20Parser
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
            export_parser = MISPtoSTIX20Parser()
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
            export_parser = MISPtoSTIX20Parser()
            export_parser.parse_misp_event(event['Event'])
            self.assertIn(
                attribute, self._import_object_attributes(export_parser.bundle)
            )

    def test_stix20_object_relations_restored_from_the_template(self):
        # The template restores what the static tables never listed or got
        # wrong: ip-port `ptr-record` was dropped in silence, employee
        # `business-unit` read back as `business_unit`, and person
        # `passport-creation` carried a table type that is not a MISP type,
        # which lost the whole object - on the observable and pattern paths,
        # the email pattern one included, where an unlisted segment used to
        # raise and lose the whole object.
        from misp_stix_converter import MISPtoSTIX20Parser
        from .test_events import (
            get_event_with_email_object, get_event_with_employee_object,
            get_event_with_ip_port_object, get_event_with_person_object)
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
                    MISPtoSTIX20Parser(), event,
                    to_ids=to_ids, pattern_path=pattern_path
                )
            )
            event = get_event_with_email_object()
            event['Event']['Object'][0]['Attribute'].append(dict(header))
            self.assertIn(
                ('email-header', 'header', 'Received: from mail.circl.lu'),
                self._round_trip_object_attributes(
                    MISPtoSTIX20Parser(), event,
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
            self._round_trip_object_attributes(MISPtoSTIX20Parser(), employee)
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
            MISPtoSTIX20Parser(), person
        )
        self.assertIn(
            ('datetime', 'passport-creation'),
            {attribute[:2] for attribute in attributes}
        )
        self.assertEqual(dict(self.parser.errors), {})

    def test_stix20_empty_event_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._round_trip_empty_event(MISPtoSTIX20Parser)

    def test_stix20_escaped_pattern_values_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._round_trip_escaped_pattern_values(MISPtoSTIX20Parser)

    def test_stix20_non_pattern_values_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._round_trip_non_pattern_values(MISPtoSTIX20Parser)

    def test_stix20_custom_attribute_values_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._round_trip_custom_attribute_values(MISPtoSTIX20Parser)

    def test_stix20_non_canonical_numbers_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._round_trip_non_canonical_numbers(MISPtoSTIX20Parser)

    def test_stix20_netflow_icmp_type_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._round_trip_netflow_icmp_type(MISPtoSTIX20Parser)

    def test_stix20_stix2_pattern_object_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._round_trip_stix2_pattern_object(MISPtoSTIX20Parser)

    def test_stix20_pe_from_pattern_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._round_trip_pe_from_pattern(MISPtoSTIX20Parser)

    def test_stix20_repeated_single_value_relations_round_trip(self):
        from misp_stix_converter import MISPtoSTIX20Parser
        self._round_trip_repeated_single_value_relations(MISPtoSTIX20Parser)

    def test_stix20_unknown_custom_property_yields_an_attribute_and_a_warning(self):
        # A property neither the template nor the tables know keeps its value
        # as a text attribute under the folded relation, and the loss of
        # spelling and type is reported naming the object and the property,
        # instead of being dropped in silence - on both paths.
        from misp_stix_converter import MISPtoSTIX20Parser
        from .test_events import get_event_with_hashlookup_object
        unknown = {
            'uuid': 'a04b5c6d-7e8f-4a9b-9c0d-2d3e4f5a6b7c', 'type': 'text',
            'object_relation': 'Totally-Unknown', 'value': 'nobody knows'
        }
        for to_ids, pattern_path in ((False, False), (True, False), (True, True)):
            event = get_event_with_hashlookup_object()
            event['Event']['Object'][0]['Attribute'].append(dict(unknown))
            attributes = self._round_trip_object_attributes(
                MISPtoSTIX20Parser(), event,
                to_ids=to_ids, pattern_path=pattern_path
            )
            self.assertIn(('text', 'totally_unknown', 'nobody knows'), attributes)
            self._check_unknown_custom_property_warning(
                'hashlookup', 'x_misp_totally_unknown', 'totally_unknown',
                self.parser.warnings
            )

    def test_stix20_bundle_with_http_request_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_http_request_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_http_request_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_http_request_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_http_request_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_object(misp_object, observed_data)
        pattern = self._get_compiled_pattern(indicator)
        self._check_http_request_observable_object(
            misp_object.attributes, observables, pattern
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_identity_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_identity_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, identity = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        roles = self._check_identity_object(misp_object, identity)
        self.assertEqual(roles.object_relation, 'roles')
        self.assertEqual(roles.value, identity.x_misp_roles)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), identity=identity
        )

    def test_stix20_bundle_with_image_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_image_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_image_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_image_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_image_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_object(misp_object, observed_data)
        pattern = self._get_compiled_pattern(indicator)
        self._check_image_observable_object(misp_object.attributes, observables, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_intrusion_set_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_intrusion_set_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, intrusion_set = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        self._check_intrusion_set_object(misp_object, intrusion_set)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            intrusion_set=intrusion_set
        )

    def test_stix20_bundle_with_ip_port_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_ip_port_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_ip_port_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_ip_port_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_ip_port_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_object(misp_object, observed_data)
        pattern = self._get_compiled_pattern(indicator)
        self._check_ip_port_observable_object(misp_object.attributes, observables, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_legal_entity_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_legal_entity_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, identity = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        self._check_legal_entity_object(misp_object, identity)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), identity=identity
        )

    def test_stix20_bundle_with_lnk_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_lnk_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        (name, dir_ref, MD5, SHA1, SHA256, payload_bin, x_misp_filename, content_md5, _, size,
         ctime, mtime, atime) = self._check_indicator_object(misp_object, indicator)[1:-1].split(' AND ')
        self._check_lnk_indicator_object(
            misp_object.attributes,
            (
                atime, ctime,  mtime, name, dir_ref, MD5, SHA1, SHA256,
                payload_bin, x_misp_filename, content_md5, size
            )
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_lnk_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_lnk_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_object(misp_object, observed_data)
        pattern = self._get_compiled_pattern(indicator)
        atime, ctime, mtime = self._check_lnk_observable_object(misp_object.attributes, observables, pattern)
        file_object = observed_data.objects['0']
        self.assertEqual(atime.type, 'datetime')
        self.assertEqual(atime.object_relation, 'lnk-access-time')
        self.assertEqual(atime.value, file_object.accessed)
        self.assertEqual(ctime.type, 'datetime')
        self.assertEqual(ctime.object_relation, 'lnk-creation-time')
        self.assertEqual(ctime.value, file_object.created)
        self.assertEqual(mtime.type, 'datetime')
        self.assertEqual(mtime.object_relation, 'lnk-modification-time')
        self.assertEqual(mtime.value, file_object.modified)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_mutex_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_mutex_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_mutex_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_mutex_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_mutex_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        mutex = self._check_observed_data_object(misp_object, observed_data)['0']
        pattern = self._get_compiled_pattern(indicator)
        self._check_mutex_observable_object(misp_object.attributes, mutex, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_netflow_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_netflow_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_netflow_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_netflow_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_netflow_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_object(misp_object, observed_data)
        pattern = self._get_compiled_pattern(indicator)
        self._check_netflow_observable_object(
            misp_object.attributes, observables, pattern
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_network_connection_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_network_connection_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_network_connection_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_network_connection_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_network_connection_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_object(misp_object, observed_data)
        pattern = self._get_compiled_pattern(indicator)
        self._check_network_connection_observable_object(
            misp_object.attributes, observables, pattern
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_network_socket_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_network_socket_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        _, src_ref, _, dst_ref, _, domain_ref, dst_port, src_port, protocols, addressFamily, protocolFamily, socketType, is_listening = pattern[1:-1].split(' AND ')
        ip_src, ip_dst, hostname, port_dst, port_src, protocol, address_family, domain_family, socket_type, listening = misp_object.attributes
        self._check_network_socket_indicator_object(
            (
                ip_src, ip_dst, hostname, port_dst, port_src, protocol, address_family,
                socket_type, listening, domain_family
            ),
            (
                src_ref, dst_ref, domain_ref, dst_port, src_port, protocols, addressFamily,
                socketType, is_listening, protocolFamily
            ),
            indicator.id
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_network_socket_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_network_socket_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_object(misp_object, observed_data)
        pattern = self._get_compiled_pattern(indicator)
        src_port, dst_port, hostname, ip_src, ip_dst, protocol, address_family, domain_family, socket_type, listening = misp_object.attributes
        self._check_network_socket_observable_object(
            (
                src_port, dst_port, hostname, ip_src, ip_dst,
                protocol, address_family, socket_type, listening
            ),
            observables, pattern
        )
        self.assertEqual(domain_family.type, 'text')
        self.assertEqual(domain_family.object_relation, 'domain-family')
        self.assertEqual(
            domain_family.value,
            observed_data.objects['0'].extensions['socket-ext'].protocol_family
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_network_socket_observable_object_without_address_family(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_network_socket_observable_object_without_address_family()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(dict(self.parser.errors), {})
        event = self.parser.misp_event
        _, report, observed_data, indicator, _ = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_object(misp_object, observed_data)
        self._check_network_socket_observable_object_without_address_family(
            misp_object.attributes, observables,
            self._get_compiled_pattern(indicator)
        )

    def test_stix20_bundle_with_news_agency_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_news_agency_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, identity = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        self._check_news_agency_object(misp_object, identity)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), identity=identity
        )

    def test_stix20_bundle_with_object_references(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_object_references()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, *_ = bundle.objects
        attack_pattern, autonomous_system, btc, course_of_action, ip_port, vulnerability = self._check_misp_event_features(event, report)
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

    def test_stix20_bundle_with_organization_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_organization_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, identity = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        role = self._check_organization_object(misp_object, identity)
        self.assertEqual(role.value, identity.x_misp_role)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), identity=identity
        )

    def test_stix20_bundle_with_person_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_person_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, identity = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        role = self._check_person_object(misp_object, identity)
        self.assertEqual(role.object_relation, 'role')
        self.assertEqual(role.value, identity.x_misp_role)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), identity=identity
        )

    def test_stix20_bundle_with_process_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_process_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_process_indicator_object(misp_object.attributes, pattern[1:-1].split(' AND '))
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_process_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_process_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observables = self._check_observed_data_object(misp_object, observed_data)
        pattern = self._get_compiled_pattern(indicator)
        name, parent_process_name = self._check_process_observable_object(
            misp_object.attributes, observables, pattern
        )
        self.assertEqual(name.type, 'text')
        self.assertEqual(name.object_relation, 'name')
        self.assertEqual(name.value, observables['0'].name)
        self.assertEqual(parent_process_name.type, 'text')
        self.assertEqual(parent_process_name.object_relation, 'parent-process-name')
        self.assertEqual(parent_process_name.value, observables['1'].name)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_registry_key_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_registry_key_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_registry_key_indicator_object(
            misp_object.attributes, pattern[1:-1].split(' AND ')
        )
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_registry_key_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_registry_key_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        observable = self._check_observed_data_object(misp_object, observed_data)['0']
        self.assertEqual(misp_object.uuid, indicator.id.split("--")[1])
        pattern = self._get_compiled_pattern(indicator)
        modified_time = self._check_registry_key_observable_object(
            misp_object.attributes, observable, pattern
        )
        self.assertEqual(modified_time.type, 'datetime')
        self.assertEqual(modified_time.object_relation, 'last-modified')
        self.assertEqual(modified_time.value, observable.modified)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_registry_key_with_values_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_registry_key_with_values_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        registry, value1, value2 = self._check_misp_event_features(event, report)
        registry_key = self._check_observed_data_object(
            registry, observed_data
        )['0']
        self.assertEqual(registry.name, 'registry-key')
        key, modified, hive = registry.attributes
        self.assertTrue(all(attr.to_ids for attr in registry.attributes))
        self.assertEqual(key.object_relation, 'key')
        self.assertEqual(key.value, registry_key.key)
        self.assertEqual(modified.object_relation, 'last-modified')
        self.assertEqual(hive.object_relation, 'hive')
        self.assertEqual(hive.value, registry_key.x_misp_hive)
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
        self._populate_documentation(
            misp_object=[
                json.loads(registry.to_json()),
                json.loads(value1.to_json()),
                json.loads(value2.to_json())
            ],
            observed_data=[observed_data, indicator, relationship],
            name='registry-key with references to registry-key-value(s)',
            summary='Registry Key Object referencing multiple '
                    'Registry Key Value Objects'
        )

    def test_stix20_bundle_with_registry_key_with_values_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_registry_key_with_values_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        registry, value1, value2 = self._check_misp_event_features(event, report)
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

    def test_stix20_registry_key_value_indicator_object_round_trip(self):
        # In STIX 2.0 a to_ids registry-key-value exports as a custom
        # observable *and* a values[0] Indicator. Both carry the same uuid,
        # so import must yield a single registry-key-value.
        from misp_stix_converter import MISPtoSTIX20Parser
        from .test_events import get_event_with_registry_key_value_object
        event = get_event_with_registry_key_value_object()
        event['Event']['Object'][0]['Attribute'][0]['to_ids'] = True
        export_parser = MISPtoSTIX20Parser()
        export_parser.parse_misp_event(event['Event'])
        self.parser.load_stix_bundle(export_parser.bundle)
        self.parser.parse_stix_bundle()
        misp_objects = self.parser.misp_event.objects
        self.assertEqual(len(misp_objects), 1)
        registry_value = misp_objects[0]
        self.assertEqual(registry_value.name, 'registry-key-value')
        # The custom observable (all three values) wins over the name-only
        # Indicator, and the to_ids flag survives the round-trip.
        name, data, data_type = (
            registry_value.get_attributes_by_relation(relation)[0]
            for relation in ('name', 'data', 'data-type')
        )
        self.assertTrue(name.to_ids)
        self.assertFalse(data.to_ids)
        self.assertFalse(data_type.to_ids)

    def test_stix20_bundle_with_script_objects(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_script_objects()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, malware, tool = bundle.objects
        script_from_malware, script_from_tool = self._check_misp_event_features(event, report)
        language, state = self._check_script_object(script_from_malware, malware)
        self.assertEqual([language.value], malware.implementation_languages)
        self.assertEqual(state.value, 'Malicious')
        self._populate_documentation(
            misp_object=json.loads(script_from_malware.to_json()),
            malware=malware, name='Script object where state is "Malicious"'
        )
        language, state = self._check_script_object(script_from_tool, tool)
        self.assertEqual(language.value, tool.x_misp_language)
        self.assertEqual(state.value, 'Harmless')
        self._populate_documentation(
            misp_object=json.loads(script_from_tool.to_json()),
            tool=tool, name='Script object where state is not "Malicious"'
        )

    def test_stix20_bundle_with_url_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_url_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_url_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_url_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_url_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        url = self._check_observed_data_object(misp_object, observed_data)['0']
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        pattern = self._get_compiled_pattern(indicator)
        self._check_url_observable_object(misp_object.attributes, url, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )

    def test_stix20_bundle_with_vulnerability_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_vulnerability_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, vulnerability = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        self._check_vulnerability_object(misp_object, vulnerability)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            vulnerability=vulnerability
        )

    def test_stix20_bundle_with_vulnerability_object_without_external_references(self):
        bundle = (
            TestInternalSTIX20Bundles
            .get_bundle_with_vulnerability_object_without_external_references()
        )
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(self.parser.errors, {})
        event = self.parser.misp_event
        _, report, vulnerability = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        self._check_vulnerability_object_without_external_references(
            misp_object, vulnerability
        )

    def test_stix20_bundle_with_x509_indicator_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_x509_indicator_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, indicator = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        pattern = self._check_indicator_object(misp_object, indicator)
        self._check_x509_indicator_object(misp_object.attributes, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()), indicator=indicator
        )

    def test_stix20_bundle_with_x509_observable_object(self):
        bundle = TestInternalSTIX20Bundles.get_bundle_with_x509_observable_object()
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        _, report, observed_data, indicator, relationship = bundle.objects
        misp_object = self._check_misp_event_features(event, report)[0]
        x509 = self._check_observed_data_object(misp_object, observed_data)['0']
        self.assertEqual(misp_object.uuid, indicator.id.split('--')[1])
        pattern = self._get_compiled_pattern(indicator)
        self._check_x509_observable_object(misp_object.attributes, x509, pattern)
        self._populate_documentation(
            misp_object=json.loads(misp_object.to_json()),
            observed_data=[observed_data, indicator, relationship]
        )
