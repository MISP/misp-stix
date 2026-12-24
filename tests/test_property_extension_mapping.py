import json
import unittest

from misp_stix_converter import ExternalSTIX2toMISPParser
from stix2 import v21


_EXTENSION = 'extension-definition--762cf791-3a4b-46f6-9567-1ac06ef870e5'
_RULE = {
    'object_type': 'tool', 'template': 'software',
    'fields': {'product': 'name', 'provider': 'vendor', 'languages': 'language'}
}


def _tool(**fields):
    return v21.Tool(name='Example', extensions={
        _EXTENSION: {'extension_type': 'property-extension', **fields}
    })


class TestPropertyExtensionMapping(unittest.TestCase):
    def setUp(self):
        self.parser = ExternalSTIX2toMISPParser(extension_mappings={_EXTENSION: _RULE})

    def test_partial_mapping_keeps_standard_content_and_warns_for_remainder(self):
        tool = _tool(product='Example', provider='Example vendor',
                     languages=['en', 'fr'], extra='Unmapped value')
        bundle = v21.Bundle(tool)
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = json.loads(self.parser.misp_event.to_json())
        self.assertEqual(event['Galaxy'][0]['GalaxyCluster'][0]['value'], tool.name)
        software, = event['Object']
        self.assertEqual(software['name'], 'software')
        self.assertEqual(int(software['distribution']), 0)
        self.assertIn(tool.id, software['comment'])
        self.assertCountEqual(
            [(a['object_relation'], a['value']) for a in software['Attribute']],
            [('name', 'Example'), ('vendor', 'Example vendor'),
             ('language', 'en'), ('language', 'fr')]
        )
        self.assertTrue(all(not a['to_ids'] and a['disable_correlation']
                            for a in software['Attribute']))
        self.assertEqual(self.parser.warnings[bundle.id], [
            f'Unmapped STIX properties on {tool.id} in {_EXTENSION}: extra'
        ])
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        self.assertEqual(json.loads(self.parser.misp_event.to_json())['Object'], [software])
        self.parser.load_stix_bundle(v21.Bundle(v21.Tool(name='Unrelated')))
        self.parser.parse_stix_bundle()
        self.assertFalse(self.parser.misp_event.objects)

    def test_split_groupings_only_map_their_own_carriers(self):
        one, two = _tool(product='One'), _tool(product='Two')
        groups = [v21.Grouping(name=name, context='unspecified', object_refs=refs)
                  for name, refs in [('A', [one]), ('B', [one, two])]]
        self.parser.load_stix_bundle(v21.Bundle(one, two, *groups))
        self.parser.parse_stix_bundle()
        first, second = self.parser.misp_events
        self.assertEqual([o.attributes[0].value for o in first.objects], ['One'])
        self.assertCountEqual([o.attributes[0].value for o in second.objects], ['One', 'Two'])
        self.assertNotEqual(first.objects[0].uuid, second.objects[0].uuid)
        self.assertFalse(self.parser.warnings)

    def test_invalid_or_ineligible_content_stays_unmapped(self):
        valid = _tool(product='Example')
        for tool in (
            _tool(provider='Missing required name'),
            _tool(product=['One', 'Two']),
            _tool(product={'nested': 'Example'}),
            v21.Tool(name='Marked', extensions=valid.extensions,
                     object_marking_refs=[v21.TLP_RED]),
            v21.ThreatActor(name='Wrong carrier', extensions=valid.extensions)
        ):
            with self.subTest(carrier=tool.id):
                bundle = v21.Bundle(tool)
                self.parser.load_stix_bundle(bundle)
                self.parser.parse_stix_bundle()
                self.assertFalse(self.parser.misp_event.objects)
                self.assertIn('Unmapped STIX properties', self.parser.warnings[bundle.id][-1])

    def test_replacement_carrier_removes_old_extension_and_warnings(self):
        old = _tool(product='Removed', extra='Also removed')
        replacement = v21.Tool(
            id=old.id, name='Replacement', created=old.created,
            modified='2099-01-01T00:00:00.000Z'
        )
        bundle = v21.Bundle(old, replacement)
        self.parser.load_stix_bundle(bundle)
        self.parser.parse_stix_bundle()
        event = self.parser.misp_event
        self.assertEqual(event.galaxies[0].clusters[0].value, 'Replacement')
        self.assertFalse(event.objects)
        warnings = self.parser.warnings[bundle.id]
        self.assertTrue(any('Duplicate STIX object id' in w for w in warnings))
        self.assertFalse(any(_EXTENSION in w for w in warnings))

    def test_replacement_can_change_extension_definition(self):
        old = _tool(product='Removed')
        other = 'extension-definition--24a6fc90-afe5-4ba2-88d2-c31ada1c11fb'
        replacement = v21.Tool(
            id=old.id, name='Replacement', created=old.created,
            modified='2099-01-01T00:00:00.000Z',
            extensions={other: {
                'extension_type': 'property-extension', 'product': 'Current'
            }}
        )
        parser = ExternalSTIX2toMISPParser(
            extension_mappings={_EXTENSION: _RULE, other: _RULE}
        )
        parser.load_stix_bundle(v21.Bundle(old, replacement))
        parser.parse_stix_bundle()
        software, = parser.misp_event.objects
        self.assertEqual(software.attributes[0].value, 'Current')

    def test_invalid_configuration_is_rejected(self):
        for spec in (dict(_RULE, template='bad/name'),
                     dict(_RULE, fields={'product': 'unknown'}),
                     dict(_RULE, fields={'product': 'cpe'})):
            with self.assertRaises(ValueError):
                ExternalSTIX2toMISPParser(extension_mappings={_EXTENSION: spec})
