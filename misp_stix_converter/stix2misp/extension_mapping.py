"""Local, opt-in mappings for external STIX 2.1 property extensions."""

from ..tools.misp_object_templates import _is_template_name, _template_attribute_types
from pymisp import MISPObject
from pymisp.exceptions import InvalidMISPObject


class PropertyExtensionMapping:
    """Map named properties to text relations in one installed template."""

    def __init__(self, object_type: str, template: str, fields: dict):
        if not _is_template_name(template):
            raise ValueError('Invalid MISP template name')
        types = _template_attribute_types(template)
        if not fields or any(types.get(r) != 'text' for r in fields.values()):
            raise ValueError(f'Expected text relations in template {template}')
        if 'extension_type' in fields:
            raise ValueError('extension_type is reserved')
        self.object_type = object_type
        self.template = template
        self.fields = dict(fields)

    def convert(self, parser, obj, identifier, body):
        if (obj['type'] != self.object_type or obj.get('object_marking_refs')
                or obj.get('granular_markings')):
            return set()
        source = f"{obj['id']} - {identifier}"
        seed = f'{parser.misp_event.uuid} - {source} - {self.template}'
        result = MISPObject(self.template)
        result.uuid = parser._create_v5_uuid(seed)
        result.comment = source
        result.distribution = 0
        mapped = set()
        for field, relation in self.fields.items():
            if field not in body:
                continue
            raw = body[field]
            values = raw if isinstance(raw, list) else [raw]
            if not values or not all(
                    isinstance(value, str) and value.strip().strip('\x00')
                    for value in values):
                continue
            for index, value in enumerate(values):
                result.add_attribute(
                    relation, value=value, to_ids=False, disable_correlation=True,
                    uuid=parser._create_v5_uuid(f'{seed} - {field} - {index}')
                )
            mapped.add(field)
        if not mapped:
            return set()
        try:
            # Required fields and single-valued relations apply to the
            # assembled object, including values from different properties.
            result.to_dict(strict=True)
        except InvalidMISPObject:
            parser._add_warning(f'Incomplete or invalid {self.template} for {source}')
            return set()
        parser.misp_event.add_object(result)
        return mapped
