import unittest

from misp_stix_converter import ExternalSTIX2toMISPParser
from stix2 import v21


class TestExternalConversionWarnings(unittest.TestCase):
    def test_property_names_only_on_tool_and_relationship(self):
        extension = 'extension-definition--b31c97a3-4f37-4f78-8857-11e7446a14f2'
        fields = {extension: {
            'extension_type': 'property-extension',
            'provider': 'private provider', 'access': ['private access']
        }}
        actor = v21.ThreatActor(name='Actor')
        tool = v21.Tool(name='Tool', extensions=fields)
        uses = v21.Relationship(actor, 'uses', tool, extensions=fields)
        bundle = v21.Bundle(uses, actor, tool)
        parser = ExternalSTIX2toMISPParser()
        parser.load_stix_bundle(bundle)
        parser.parse_stix_bundle()
        self.assertEqual(parser.diagnostics()['warnings'][bundle.id], [
            f'Unmapped STIX properties on {obj.id} in {extension}: access, provider'
            for obj in (uses, tool)
        ])
        self.assertFalse(parser.errors)

    def test_missing_endpoint_and_parallel_edges(self):
        actor = v21.ThreatActor(name='Actor')
        tool = v21.Tool(name='Tool')
        absent = v21.Tool(name='Absent')
        first = v21.Relationship(actor, 'uses', tool)
        second = v21.Relationship(actor, 'uses', tool)
        dangling = v21.Relationship(actor, 'uses', absent)
        bundle = v21.Bundle(first, second, dangling, actor, tool)
        parser = ExternalSTIX2toMISPParser()
        parser.load_stix_bundle(bundle)
        parser.parse_stix_bundle()
        self.assertEqual(parser.warnings[bundle.id], [
            f'STIX relationships {first.id} and {second.id} share '
            'one reference in the relationship index',
            f'STIX relationship {dangling.id} has unloaded endpoints: {absent.id}'
        ])
