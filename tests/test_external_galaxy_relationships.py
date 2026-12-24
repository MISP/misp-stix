import json
import unittest

from misp_stix_converter import ExternalSTIX2toMISPParser
from stix2 import v21


class TestExternalGalaxyRelationships(unittest.TestCase):
    def test_uses_links_the_importing_organisations_clusters(self):
        actor = v21.ThreatActor(name='Example actor')
        tool = v21.Tool(name='Example tool')
        uses = v21.Relationship(actor, 'uses', tool)
        bundle = v21.Bundle(uses, actor, tool)
        parser = ExternalSTIX2toMISPParser()
        endpoints = set()
        for organisation in ('df8c0c53-4f41-4af6-8588-274feddf251c',
                             'aad3266c-4074-4010-9c74-475798217cd0'):
            parser.load_stix_bundle(bundle)
            parser.parse_stix_bundle(organisation_uuid=organisation)
            event = json.loads(parser.misp_event.to_json())
            clusters = {
                c['value']: c for galaxy in event['Galaxy']
                for c in galaxy['GalaxyCluster']
            }
            source, target = clusters[actor.name], clusters[tool.name]
            self.assertEqual(len(source.get('GalaxyClusterRelation', [])), 1)
            relation, = source['GalaxyClusterRelation']
            self.assertEqual(relation['galaxy_cluster_uuid'], source['uuid'])
            self.assertEqual(relation['referenced_galaxy_cluster_uuid'],
                             target['uuid'])
            self.assertEqual(relation['referenced_galaxy_cluster_type'], 'uses')
            self.assertFalse(target.get('GalaxyClusterRelation'))
            endpoints.add((source['uuid'], target['uuid']))
        self.assertEqual(len(endpoints), 2)
