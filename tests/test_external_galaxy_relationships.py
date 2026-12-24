import json
import unittest

from misp_stix_converter import ExternalSTIX2toMISPParser
from stix2 import v20, v21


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

    def test_stix20_distinct_predicates_and_missing_target(self):
        actor = v20.ThreatActor(name='Actor', labels=['crime-syndicate'])
        tool = v20.Tool(name='Tool', labels=['unknown'])
        absent = v20.Tool(name='Absent', labels=['unknown'])
        parser = ExternalSTIX2toMISPParser()
        parser.load_stix_bundle(v20.Bundle(
            actor, tool, v20.Relationship(actor, 'uses', tool),
            v20.Relationship(actor, 'related-to', tool),
            v20.Relationship(actor, 'uses', absent)
        ))
        parser.parse_stix_bundle()
        source, target = self._endpoints(parser.misp_event)
        self.assertCountEqual(
            self._links(source), [(target.uuid, 'uses'), (target.uuid, 'related-to')]
        )

    def test_cluster_on_attribute_with_sighting(self):
        actor, tool = v21.ThreatActor(name='Actor'), v21.Tool(name='Tool')
        indicator = v21.Indicator(
            pattern_type='stix', pattern="[domain-name:value = 'example.org']"
        )
        parser = ExternalSTIX2toMISPParser()
        parser.load_stix_bundle(v21.Bundle(
            actor, tool, indicator, v21.Sighting(sighting_of_ref=indicator),
            v21.Relationship(indicator, 'indicates', actor),
            v21.Relationship(actor, 'uses', tool)
        ))
        parser.parse_stix_bundle()
        attribute, = parser.misp_event.attributes
        galaxy, = attribute.galaxies
        source, = galaxy.clusters
        target, = parser.misp_event.galaxies[0].clusters
        self.assertEqual(source.value, actor.name)
        self.assertEqual(target.value, tool.name)
        self.assertEqual(self._links(source), [(target.uuid, 'uses')])

    def test_relationship_is_scoped_to_its_grouping(self):
        actor, tool = v21.ThreatActor(name='Actor'), v21.Tool(name='Tool')
        uses = v21.Relationship(actor, 'uses', tool)
        group_a = v21.Grouping(
            name='First', context='unspecified', object_refs=[actor, tool, uses]
        )
        group_b = v21.Grouping(
            name='Second', context='unspecified', object_refs=[actor, tool]
        )
        parser = ExternalSTIX2toMISPParser()
        parser.load_stix_bundle(v21.Bundle(actor, tool, uses, group_a, group_b))
        parser.parse_stix_bundle()
        first, second = parser.misp_events
        source, target = self._endpoints(first)
        self.assertEqual(self._links(source), [(target.uuid, 'uses')])
        self.assertEqual(self._links(self._endpoints(second)[0]), [])

    def test_parser_reuse_and_tags_mode(self):
        actor, tool = v21.ThreatActor(name='Actor'), v21.Tool(name='Tool')
        uses = v21.Relationship(actor, 'uses', tool)
        parser = ExternalSTIX2toMISPParser()
        parser.load_stix_bundle(v21.Bundle(actor, tool, uses))
        parser.parse_stix_bundle(galaxies_as_tags=True)
        self.assertFalse(parser.misp_event.galaxies)
        self.assertEqual(len(parser.misp_event.tags), 2)
        parser.load_stix_bundle(v21.Bundle(
            actor, tool, v21.Relationship(tool, 'related-to', actor)
        ))
        parser.parse_stix_bundle()
        source, target = self._endpoints(parser.misp_event)
        self.assertEqual(self._links(source), [])
        self.assertEqual(self._links(target), [(source.uuid, 'related-to')])

    @staticmethod
    def _endpoints(event):
        by_name = {c.value: c for g in event.galaxies for c in g.clusters}
        return by_name['Actor'], by_name['Tool']

    @staticmethod
    def _links(cluster):
        return [(r.referenced_galaxy_cluster_uuid, r.referenced_galaxy_cluster_type)
                for r in cluster.cluster_relations]
