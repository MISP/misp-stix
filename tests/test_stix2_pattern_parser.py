import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from stix2 import Bundle, IPv4Address, Indicator, ObservedData
from misp_stix_converter import stix_2_to_misp
from misp_stix_converter.stix2misp.converters import (
    ExternalSTIX2IndicatorConverter, InternalSTIX2IndicatorConverter
)
from misp_stix_converter.stix2misp.exceptions import InvalidSTIXPatternError
from misp_stix_converter.stix2misp.external_stix2_to_misp import (
    ExternalSTIX2toMISPParser
)
from misp_stix_converter.stix2misp.internal_stix2_to_misp import (
    InternalSTIX2toMISPParser
)
from misp_stix_converter.stix2misp.stix2_pattern_parser import (
    STIX2PatternParser
)


class TestSTIX2PatternParserLiterals(unittest.TestCase):

    def _parse(self, pattern: str, spec_version: str = '2.1') -> STIX2PatternParser:
        parser = STIX2PatternParser()
        parser.handle_indicator(
            {'spec_version': spec_version, 'pattern': pattern}
        )
        return parser

    def test_timestamp_literal_v21(self):
        parser = self._parse(
            "[x509-certificate:validity_not_after = t'2016-12-07T23:59:59Z']"
        )
        self.assertTrue(parser.valid)
        self.assertEqual(
            parser.pattern.comparisons['x509-certificate'],
            [[['validity_not_after'], '=', '2016-12-07T23:59:59Z']]
        )

    def test_timestamp_literal_v20(self):
        parser = self._parse(
            "[x509-certificate:validity_not_after = t'2016-12-07T23:59:59Z']",
            spec_version='2.0'
        )
        self.assertTrue(parser.valid)
        self.assertEqual(
            parser.pattern.comparisons['x509-certificate'],
            [[['validity_not_after'], '=', '2016-12-07T23:59:59Z']]
        )

    def test_hex_literal(self):
        parser = self._parse("[file:magic_number_hex = h'504B0304']")
        self.assertTrue(parser.valid)
        self.assertEqual(
            parser.pattern.comparisons['file'],
            [[['magic_number_hex'], '=', '504B0304']]
        )

    def test_timestamp_literal_set(self):
        parser = self._parse(
            "[x509-certificate:validity_not_after IN "
            "(t'2016-12-07T23:59:59Z', t'2017-12-07T23:59:59Z')]"
        )
        self.assertTrue(parser.valid)
        self.assertEqual(
            parser.pattern.comparisons['x509-certificate'],
            [[
                ['validity_not_after'],
                'IN',
                ('2016-12-07T23:59:59Z', '2017-12-07T23:59:59Z')
            ]]
        )

    def test_timestamp_literal_single_element_set(self):
        parser = self._parse(
            "[x509-certificate:validity_not_after IN (t'2016-12-07T23:59:59Z')]"
        )
        self.assertTrue(parser.valid)
        self.assertEqual(
            parser.pattern.comparisons['x509-certificate'],
            [[['validity_not_after'], 'IN', '2016-12-07T23:59:59Z']]
        )

    def test_hex_literal_set(self):
        parser = self._parse(
            "[file:magic_number_hex IN (h'504B0304', h'CAFEBABE')]"
        )
        self.assertTrue(parser.valid)
        self.assertEqual(
            parser.pattern.comparisons['file'],
            [[['magic_number_hex'], 'IN', ('504B0304', 'CAFEBABE')]]
        )

    def test_standard_literals_unchanged(self):
        str_parser = self._parse("[file:name IN ('a.exe', 'b.exe')]")
        self.assertTrue(str_parser.valid)
        self.assertEqual(
            str_parser.pattern.comparisons['file'],
            [[['name'], 'IN', ('a.exe', 'b.exe')]]
        )
        bin_parser = self._parse("[artifact:payload_bin = b'dGVzdA==']")
        self.assertTrue(bin_parser.valid)
        self.assertEqual(
            bin_parser.pattern.comparisons['artifact'],
            [[['payload_bin'], '=', b'dGVzdA==']]
        )

    def test_validate_value_edge_cases(self):
        validate = STIX2PatternParser._STIX2PatternParser__validate_value
        self.assertEqual(validate("not valid (syntax"), "not valid (syntax")
        self.assertEqual(validate("true"), "true")
        self.assertEqual(validate("t'a', 'b'"), "t'a', 'b'")
        self.assertEqual(
            validate("(t'2020-01-01T00:00:00Z', \"see (t'foo')\")"),
            ('2020-01-01T00:00:00Z', "see (t'foo')"),
        )

    def test_bundle_with_timestamp_indicator_and_observable_imports(self):
        bundle = {
            'type': 'bundle',
            'id': 'bundle--5f0c1b1e-6c0e-4a53-9d53-0f6a5f1f2a01',
            'objects': [
                {
                    'type': 'indicator',
                    'spec_version': '2.1',
                    'id': 'indicator--5f0c1b1e-6c0e-4a53-9d53-0f6a5f1f2a02',
                    'created': '2026-01-01T00:00:00.000Z',
                    'modified': '2026-01-01T00:00:00.000Z',
                    'pattern': (
                        "[x509-certificate:validity_not_after = "
                        "t'2016-12-07T23:59:59Z']"
                    ),
                    'pattern_type': 'stix',
                    'valid_from': '2026-01-01T00:00:00Z',
                },
                {
                    'type': 'ipv4-addr',
                    'spec_version': '2.1',
                    'id': 'ipv4-addr--5f0c1b1e-6c0e-4a53-9d53-0f6a5f1f2a03',
                    'value': '198.51.100.7',
                },
            ],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_path = Path(tmpdir) / 'bundle.json'
            bundle_path.write_text(json.dumps(bundle), encoding='utf-8')
            result = stix_2_to_misp(str(bundle_path))
            self.assertEqual(result.get('success'), 1)
            self.assertNotIn('errors', result)
            out_data = json.loads(
                Path(result['results'][0]).read_text(encoding='utf-8')
            )
            values = [
                attr['value'] for attr in out_data.get('Attribute', [])
            ]
            self.assertIn('198.51.100.7', values)

    def test_external_invalid_pattern_does_not_abort_bundle_load(self):
        bad_indicator = Indicator(
            id='indicator--5f0c1b1e-6c0e-4a53-9d53-0f6a5f1f2a99',
            pattern="[ipv4-addr:value = '198.51.100.9']",
            pattern_type='stix',
        )
        good_indicator = Indicator(
            id='indicator--5f0c1b1e-6c0e-4a53-9d53-0f6a5f1f2a96',
            pattern="[ipv4-addr:value = '198.51.100.10']",
            pattern_type='stix',
        )
        ip_obj = IPv4Address(
            id='ipv4-addr--5f0c1b1e-6c0e-4a53-9d53-0f6a5f1f2a98',
            value='198.51.100.8',
        )
        bundle = Bundle(
            id='bundle--5f0c1b1e-6c0e-4a53-9d53-0f6a5f1f2a97',
            objects=[bad_indicator, good_indicator, ip_obj],
            allow_custom=True,
        )
        orig_compile = ExternalSTIX2IndicatorConverter._compile_stix_pattern

        def fake_compile(conv_self, indicator):
            if indicator.id == bad_indicator.id:
                raise InvalidSTIXPatternError(indicator.pattern)
            return orig_compile(conv_self, indicator)

        parser = ExternalSTIX2toMISPParser()
        with patch.object(
            ExternalSTIX2IndicatorConverter,
            '_compile_stix_pattern',
            new=fake_compile,
        ):
            parser.load_stix_bundle(bundle)
            parser.parse_stix_bundle()
        values = [attr.value for attr in parser.misp_event.attributes]
        self.assertIn('198.51.100.8', values)
        self.assertIn('198.51.100.10', values)
        self.assertNotIn(bad_indicator.id, parser._indicator_references)
        self.assertIn(good_indicator.id, parser._indicator_references)
        self.assertTrue(parser.errors)

    def test_internal_invalid_pattern_does_not_abort_reference_setup(self):
        bad_indicator = Indicator(
            id='indicator--5f0c1b1e-6c0e-4a53-9d53-0f6a5f1f2b01',
            pattern="[ipv4-addr:value = '198.51.100.9']",
            pattern_type='stix',
        )
        good_indicator = Indicator(
            id='indicator--5f0c1b1e-6c0e-4a53-9d53-0f6a5f1f2b04',
            pattern="[ipv4-addr:value = '198.51.100.11']",
            pattern_type='stix',
        )
        obs_ip = IPv4Address(
            id='ipv4-addr--5f0c1b1e-6c0e-4a53-9d53-0f6a5f1f2b02',
            value='198.51.100.11',
        )
        observed = ObservedData(
            id='observed-data--5f0c1b1e-6c0e-4a53-9d53-0f6a5f1f2b03',
            first_observed='2026-01-01T00:00:00Z',
            last_observed='2026-01-01T00:00:00Z',
            number_observed=1,
            object_refs=[obs_ip.id],
        )
        orig_compile = InternalSTIX2IndicatorConverter._compile_stix_pattern

        def fake_compile(conv_self, indicator):
            if indicator.id == bad_indicator.id:
                raise InvalidSTIXPatternError(indicator.pattern)
            return orig_compile(conv_self, indicator)

        parser = InternalSTIX2toMISPParser()
        parser._indicator = {
            bad_indicator.id: bad_indicator,
            good_indicator.id: good_indicator,
        }
        parser._observed_data = {observed.id: observed}
        with patch.object(
            InternalSTIX2IndicatorConverter,
            '_compile_stix_pattern',
            new=fake_compile,
        ):
            parser._set_indicator_references()
        self.assertNotIn(
            '5f0c1b1e-6c0e-4a53-9d53-0f6a5f1f2b01',
            parser._indicator_references,
        )
        self.assertEqual(
            parser._indicator_references.get(
                '5f0c1b1e-6c0e-4a53-9d53-0f6a5f1f2b04'
            ),
            ('198.51.100.11',),
        )
