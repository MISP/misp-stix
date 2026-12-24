import json
import unittest

from misp_stix_converter import ExternalSTIX2toMISPParser
from stix2 import v21


class TestGalaxyRelationshipNotes(unittest.TestCase):
    def setUp(self):
        self.actor = v21.ThreatActor(name='Actor')
        self.tool = v21.Tool(name='Tool')
        self.first = v21.Relationship(
            self.actor, 'uses', self.tool, description='First use', confidence=0
        )
        self.second = v21.Relationship(
            self.actor, 'uses', self.tool, description='Second use'
        )
        self.bundle = v21.Bundle(self.actor, self.tool, self.first, self.second)
        self.parser = ExternalSTIX2toMISPParser()

    def convert(self, **kwargs):
        self.parser.load_stix_bundle(self.bundle)
        self.parser.parse_stix_bundle(**kwargs)
        return json.loads(self.parser.misp_event.to_json())

    def test_two_relationships_share_one_link_and_keep_both_descriptions(self):
        event = self.convert(galaxy_relationship_notes=True)
        clusters = {c['value']: c for g in event['Galaxy'] for c in g['GalaxyCluster']}
        link, = clusters['Actor']['GalaxyClusterRelation']
        self.assertEqual(len(event['Note']), 2)
        records = {}
        for note in event['Note']:
            self.assertEqual(int(note['distribution']), 0)
            self.assertEqual(note['object_uuid'], event['uuid'])
            record = json.loads(note['note'])
            self.assertEqual(record['galaxy_cluster_uuid'], link['galaxy_cluster_uuid'])
            self.assertEqual(record['referenced_galaxy_cluster_uuid'], clusters['Tool']['uuid'])
            self.assertEqual(record['relationship_type'], 'uses')
            records[record['id']] = record
        self.assertEqual(records[self.first.id]['confidence'], 0)
        self.assertEqual(records[self.first.id]['description'], 'First use')
        self.assertEqual(records[self.second.id]['description'], 'Second use')
        uuids = {note['uuid'] for note in event['Note']}
        self.assertEqual(len(uuids), 2)
        again = self.convert(galaxy_relationship_notes=True)
        self.assertEqual(uuids, {note['uuid'] for note in again['Note']})
        self.assertFalse(self.convert().get('Note'))

    def test_markings_and_missing_targets_do_not_create_notes(self):
        marked = v21.Relationship(
            self.actor, 'uses', self.tool, object_marking_refs=[v21.TLP_RED],
            description='Marked description'
        )
        missing = v21.Relationship(self.actor, 'uses', v21.Tool(name='Absent'))
        self.bundle = v21.Bundle(self.actor, self.tool, marked, missing)
        self.assertFalse(self.convert(galaxy_relationship_notes=True).get('Note'))
        self.assertIn(f'Skipped note for marked STIX relationship {marked.id}',
                      self.parser.warnings[self.bundle.id])
