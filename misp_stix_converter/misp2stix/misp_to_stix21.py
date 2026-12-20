#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from .exceptions import InvalidHashValueError, _UnbuildableRecordError
from .misp_to_stix2 import (
    MISPtoSTIX2Parser, _PatternLocation, _misp_time_fields)
from .stix21_mapping import MISPtoSTIX21Mapping
from ..misp_stix_mapping import _ACS_EXTENSION_ID
from ..tools.misp_object_templates import (
    _MISP_ATTRIBUTE_EXTENSION_ID, _MISP_GALAXY_CLUSTER_EXTENSION_ID,
    _MISP_OBJECT_EXTENSION_ID, _MISP_PROPERTY_EXTENSION_ID,
    _extension_property_name)
from base64 import b64encode
from collections import defaultdict
from datetime import datetime
from math import isfinite
from re import fullmatch
from pycountry import countries
from pymisp import (
    MISPAttribute, MISPEventReport, MISPGalaxy, MISPGalaxyCluster, MISPNote,
    MISPObject, MISPOpinion)
from stix2.exceptions import STIXError
from stix2.properties import (
    BinaryProperty, BooleanProperty, DictionaryProperty, IDProperty,
    ListProperty, ReferenceProperty, StringProperty, TimestampProperty)
from stix2.utils import format_datetime
from stix2.v21.bundle import Bundle
from stix2.v21.common import MarkingDefinition
from stix2.v21.observables import (
    Artifact, AutonomousSystem, Directory, DomainName, EmailAddress,
    EmailMessage, EmailMIMEComponent, File, IPv4Address, IPv6Address,
    MACAddress, Mutex, NetworkTraffic, Process, Software, URL, UserAccount,
    WindowsPEBinaryExt, WindowsPESection, WindowsRegistryKey,
    WindowsRegistryValueType, X509Certificate)
from stix2.v21.sdo import (
    AttackPattern, Campaign, CourseOfAction, CustomObject, Grouping, Identity,
    Indicator, IntrusionSet, Location, Malware, MalwareAnalysis, Note,
    ObservedData, Opinion, Report, ThreatActor, Tool, Vulnerability)
from stix2.v21.sro import Relationship, Sighting
from stix2.v21.vocab import HASHING_ALGORITHM
from typing import Any, Optional, Union

_NOTE_REFERENCE_TYPES = (
    'attack-pattern', 'campaign', 'course-of-action', 'identity', 'indicator',
    'intrusion-set', 'malware', 'misp-attribute', 'misp-galaxy-cluster',
    'misp-object', 'observed-data', 'report', 'threat-actor', 'tool',
    'vulnerability', 'x-misp-attribute', 'x-misp-galaxy-cluster',
    'x-misp-object'
)
_STIX_OBJECT_TYPING = Union[
    AttackPattern, Campaign, CourseOfAction, CustomObject, Identity,
    Indicator, IntrusionSet, Location, Malware, Note, ObservedData, Tool,
    Vulnerability, dict
]
_MISP_EXTENSION_IDS = (
    _MISP_ATTRIBUTE_EXTENSION_ID, _MISP_GALAXY_CLUSTER_EXTENSION_ID,
    _MISP_OBJECT_EXTENSION_ID, _MISP_PROPERTY_EXTENSION_ID
)
# The extension step of a pattern path to a MISP value, its id quoted as
# `_misp_value_pattern_path` quotes it: a MISP value holding the same text
# escapes its quotes
_PROPERTY_EXTENSION_PATH = 'extensions.' + MISPtoSTIX2Parser._quote_segment(
    _MISP_PROPERTY_EXTENSION_ID
)
_object_attributes_additional_fields = ('category', 'comment', 'uuid')
_object_attributes_fields = ('type', 'object_relation', 'value')


# The custom types STIX 2.1 wrote before the MISP Extensions. The export no
# longer writes them, but they stay registered: the import reads the
# `x-misp-*` objects of the bundles exported before by attribute
@CustomObject(
    'x-misp-attribute',
    [
        ('id', IDProperty('x-misp-attribute', spec_version='2.1')),
        ('labels', ListProperty(StringProperty, required=True)),
        ('created', TimestampProperty(required=True, precision='millisecond')),
        ('modified', TimestampProperty(required=True, precision='millisecond')),
        ('created_by_ref', ReferenceProperty(valid_types='identity', spec_version='2.1')),
        ('object_marking_refs', ListProperty(ReferenceProperty(valid_types='marking-definition', spec_version='2.1'))),
        ('x_misp_type', StringProperty(required=True)),
        ('x_misp_value', StringProperty(required=True)),
        ('x_misp_comment', StringProperty()),
        ('x_misp_category', StringProperty())
    ]
)
class CustomAttribute():
    pass


@CustomObject(
    'x-misp-object',
    [
        ('id', IDProperty('x-misp-object', spec_version='2.1')),
        ('labels', ListProperty(StringProperty, required=True)),
        ('created', TimestampProperty(required=True, precision='millisecond')),
        ('modified', TimestampProperty(required=True, precision='millisecond')),
        ('created_by_ref', ReferenceProperty(valid_types='identity', spec_version='2.1')),
        ('object_marking_refs', ListProperty(ReferenceProperty(valid_types='marking-definition', spec_version='2.1'))),
        ('x_misp_name', StringProperty(required=True)),
        ('x_misp_attributes', ListProperty(DictionaryProperty())),
        ('x_misp_comment', StringProperty()),
        ('x_misp_meta_category', StringProperty())
    ]
)
class CustomMispObject():
    pass


@CustomObject(
    'x-misp-galaxy-cluster',
    [
        ('id', IDProperty('x-misp-galaxy-cluster')),
        ('labels', ListProperty(StringProperty, required=True)),
        ('created', TimestampProperty(precision='millisecond')),
        ('modified', TimestampProperty(precision='millisecond')),
        ('created_by_ref', ReferenceProperty(valid_types='identity', spec_version='2.1')),
        ('x_misp_name', StringProperty(required=True)),
        ('x_misp_type', StringProperty(required=True)),
        ('x_misp_value', StringProperty(required=True)),
        ('x_misp_description', StringProperty(required=True)),
        ('x_misp_meta', DictionaryProperty()),
        ('x_misp_original_names', DictionaryProperty())
    ]
)
class CustomGalaxyCluster:
    pass


# The MISP records no STIX object maps, as the types their MISP Extensions
# define. stix2 names the definition in `extensions` itself, and a Bundle,
# Sighting or Relationship takes their id with no `allow_custom`
@CustomObject(
    'misp-attribute',
    [
        ('attribute_type', StringProperty(required=True)),
        ('value', StringProperty(required=True)),
        ('category', StringProperty(required=True)),
        ('comment', StringProperty()),
        ('to_ids', BooleanProperty(required=True)),
        ('first_seen', TimestampProperty()),
        ('last_seen', TimestampProperty()),
        ('data', BinaryProperty())
    ],
    extension_name=_MISP_ATTRIBUTE_EXTENSION_ID
)
class MISPAttributeSDO:
    pass


@CustomObject(
    'misp-object',
    [
        ('name', StringProperty(required=True)),
        ('meta_category', StringProperty(required=True)),
        ('comment', StringProperty()),
        ('attributes', ListProperty(DictionaryProperty(), required=True)),
        ('first_seen', TimestampProperty()),
        ('last_seen', TimestampProperty())
    ],
    extension_name=_MISP_OBJECT_EXTENSION_ID
)
class MISPObjectSDO:
    pass


@CustomObject(
    'misp-galaxy-cluster',
    [
        ('galaxy_name', StringProperty(required=True)),
        ('galaxy_type', StringProperty(required=True)),
        ('galaxy_description', StringProperty()),
        ('value', StringProperty(required=True)),
        ('description', StringProperty()),
        ('meta', DictionaryProperty()),
        ('original_names', DictionaryProperty())
    ],
    extension_name=_MISP_GALAXY_CLUSTER_EXTENSION_ID
)
class MISPGalaxyClusterSDO:
    pass


class MISPtoSTIX21Parser(MISPtoSTIX2Parser):
    _misp_value_location = 'in the MISP property extension'

    def __init__(self, use_cti_uuids=False):
        super().__init__(use_cti_uuids)
        self._version = '2.1'
        self._mapping = MISPtoSTIX21Mapping
        # The MISP property extension bodies of the last Observed Data's
        # observables, which its Indicator pattern compares, by the STIX type
        # the pattern names and the reference it steps through
        self._misp_value_bodies: dict = {}

    def _parse_event_report(
            self, event_report: MISPEventReport | dict) -> Note:
        timestamp = self._parse_timestamp_value(event_report)
        note_args = {
            'id': f"note--{event_report['uuid']}", 'created': timestamp,
            'modified': timestamp, 'content': event_report['content'],
            'abstract': event_report['name'], **self.shared_args,
            'labels': ['misp:data-layer="Event Report"']
        }
        references = dict.fromkeys(
            self._parse_event_report_references(event_report)
        )
        note_args['object_refs'] = (
            list(references) if references else self._handle_empty_note_refs()
        )
        if any(ref.startswith('x-misp-') for ref in note_args['object_refs']):
            note_args['allow_custom'] = True
        return self._create_note(note_args)

    def _handle_empty_object_refs(self, object_id: str, timestamp: datetime):
        note_args = {
            'id': f"note--{self._misp_event['uuid']}", 'created': timestamp,
            'modified': timestamp, 'object_refs': [object_id],
            **self.shared_args, 'content': (
                'This MISP Event is empty and contains '
                'no attribute, object, galaxy or tag.'
            ),
        }
        self._append_SDO(self._create_note(note_args))

    def _handle_markings(self, object_args: dict, markings: tuple):
        marking_ids = []
        confidence_score = []
        for marking in markings:
            if marking in self._markings:
                marking_ids.append(self._markings[marking]['marking'].id)
                continue
            marking_definition = self._mapping.tlp_markings(marking)
            if marking_definition is None:
                marking_definition = self._mapping.tlp2_markings(marking)
            if marking_definition is not None:
                marking_id = marking_definition.id
                if marking_id not in self.unique_ids:
                    self._markings[marking] = {
                        'marking': marking_definition, 'used': False
                    }
                    self.unique_ids[marking_id] = marking_id
                marking_ids.append(marking_id)
                continue
            score = self._mapping.confidence_tags(marking)
            if score is not None:
                confidence_score.append(score)
            object_args['labels'].append(marking)
        if confidence_score:
            object_args['confidence'] = min(confidence_score)
        if marking_ids:
            object_args['object_marking_refs'] = marking_ids

    @staticmethod
    def _analyst_layers(event):
        yield 'Event', event
        for kind in ('Attribute', 'Object', 'EventReport'):
            for row in event.get(kind) or ():
                if not hasattr(row, 'get'):
                    continue
                yield kind, row
                if kind == 'Object':
                    for attribute in row.get('Attribute') or ():
                        if hasattr(attribute, 'get'):
                            yield 'Attribute', attribute

    def _parse_misp_event(self, misp_event):
        # PyMISP 3.0.0 replaces the explicit source of a flat Relationship
        # with its container on load. Save the original pair on every layer.
        self._link_sources = {}
        if isinstance(misp_event, dict):
            event = misp_event.get('Event', misp_event)
            for _, layer in self._analyst_layers(event):
                for link in layer.get('Relationship') or ():
                    if (isinstance(link, dict) and link.get('uuid')
                            and link.get('object_type') and link.get('object_uuid')):
                        self._link_sources[link['uuid']] = (
                            link['object_type'], link['object_uuid']
                        )
        super()._parse_misp_event(misp_event)

    @staticmethod
    def _analyst_refs(record, stix_objects):
        parent = record.get('object_type')
        if parent in ('Note', 'Opinion') and record.get('object_uuid'):
            return [f"{parent.lower()}--{record['object_uuid']}"]
        return [obj['id'] for obj in stix_objects]

    def _handle_analyst_data(self, *stix_objects, data_layer=None):
        super()._handle_analyst_data(*stix_objects, data_layer=data_layer)
        if data_layer is not None:
            return
        # All event layers have now been emitted, including forward targets.
        report = stix_objects[0]
        event = self._misp_event
        layers = list(self._analyst_layers(event))
        for _, layer in tuple(layers):
            for kind in ('Note', 'Opinion'):
                layers.extend((kind, row) for row in layer.get(kind, []))
        if not any(layer.get('Relationship') for _, layer in layers):
            return
        # Never substitute a raw SCO for the Observed Data carrying it.
        refs = {}
        for ref in self.object_refs:
            kind, uuid = ref.split('--', 1)
            if kind in (*_NOTE_REFERENCE_TYPES, 'location', 'opinion', 'note'):
                refs.setdefault(uuid, ref)
        endpoints = {(kind, row['uuid']): refs[row['uuid']]
                     for kind, row in layers if row.get('uuid') in refs}
        endpoints['Event', event['uuid']] = report['id']
        seen = set()
        for kind, layer in layers:
            for link in layer.get('Relationship', []):
                uuid = link.get('uuid')
                if uuid and uuid in seen:
                    continue
                seen.add(uuid)
                source = self._link_sources.get(uuid, (
                    link.get('object_type', kind),
                    link.get('object_uuid', layer['uuid'])
                ))
                target = (link.get('related_object_type'),
                          link.get('related_object_uuid'))
                verb = link.get('relationship_type', '')
                if (not uuid or source not in endpoints or target not in endpoints
                        or not isinstance(verb, str)
                        or not fullmatch('[a-z][a-z0-9-]*', verb)):
                    self._add_warning(
                        f'Skipping Analyst Relationship {uuid}: missing UUID, '
                        'unresolved endpoint or unsupported STIX verb'
                    )
                    continue
                if str(link.get('distribution', 0)) != '0':
                    self._add_warning(
                        'Analyst Relationship distribution cannot be transferred '
                        'in STIX. Review the audience before sharing.'
                    )
                args = {
                    'id': f'relationship--{uuid}', 'relationship_type': verb,
                    'labels': ['misp:context-layer="Analyst Relationship"'],
                    'source_ref': endpoints[source],
                    'target_ref': endpoints[target], 'allow_custom': True,
                }
                self._set_fixed_value(args, 'source_type', source[0])
                self._set_fixed_value(args, 'target_type', target[0])
                if link.get('authors'):
                    self._set_fixed_value(args, 'authors', link['authors'])
                try:
                    args.update(self._handle_analyst_time_fields(report, link))
                    relationship = self._create_relationship(args)
                except (TypeError, ValueError, STIXError) as error:
                    self._add_warning(
                        f'Skipping Analyst Relationship {uuid}: {error}'
                    )
                    continue
                getattr(self, self._results_handling_method)(relationship)

    def _handle_note_data(self, note: MISPNote | dict,
                          *stix_objects: tuple[_STIX_OBJECT_TYPING]):
        note_args = {
            'content': note['note'], 'id': f"note--{note['uuid']}",
            'labels': ['misp:context-layer="Analyst Note"'],
            'object_refs': self._analyst_refs(note, stix_objects),
            **dict(self._handle_analyst_time_fields(stix_objects[0], note))
        }
        if note.get('authors'):
            note_args['authors'] = [note['authors']]
        if note.get('language'):
            note_args['lang'] = note['language']
        if any(obj['id'].startswith('x-misp--') for obj in stix_objects):
            note_args['allow_custom'] = True
        getattr(self, self._results_handling_method)(
            self._create_note(note_args)
        )

    def _handle_opinion_data(self, opinion: MISPOpinion | dict,
                             *stix_objects: tuple[_STIX_OBJECT_TYPING]):
        opinion_value = int(opinion['opinion'])
        opinion_args = {
            'id': f"opinion--{opinion['uuid']}",
            'labels': ['misp:context-layer="Analyst Opinion"'],
            'opinion': self._parse_opinion_level(opinion_value),
            'object_refs': self._analyst_refs(opinion, stix_objects),
            **dict(self._handle_analyst_time_fields(stix_objects[0], opinion))
        }
        self._set_fixed_value(opinion_args, 'opinion', opinion_value)
        if opinion.get('authors'):
            opinion_args['authors'] = [opinion['authors']]
        if opinion.get('comment'):
            opinion_args['explanation'] = opinion['comment']
        if any(obj['id'].startswith('x-misp-') for obj in stix_objects):
            opinion_args['allow_custom'] = True
        getattr(self, self._results_handling_method)(
            self._create_opinion(opinion_args)
        )

    def _handle_opinion_object(self, sighting: dict, reference_ids: tuple[str]):
        opinion_args = {
            'id': f"opinion--{sighting['uuid']}",
            'type': 'opinion', 'explanation': 'False positive Sighting',
            'opinion': 'strongly-disagree', 'object_refs': reference_ids
        }
        if sighting.get('date_sighting', ''):
            date_sighting = self._datetime_from_timestamp(
                sighting['date_sighting']
            )
            opinion_args.update(
                {'created': date_sighting, 'modified': date_sighting}
            )
        if sighting.get('Organisation', {}):
            name = sighting['Organisation']['name']
            opinion_args['authors'] = [name]
            self._set_fixed_value(
                opinion_args, 'author_ref', self._handle_sighting_identity(
                    sighting['Organisation']['uuid'], name
                )
            )
        getattr(self, self._results_handling_method)(
            self._create_opinion(opinion_args)
        )

    def _handle_unpublished_report(self, report_args: dict) -> Grouping:
        grouping_id = f"grouping--{self._misp_event['uuid']}"
        if not self.object_refs:
            self._handle_empty_object_refs(grouping_id, report_args['modified'])
        report_args.update(
            {
                'id': grouping_id, 'type': 'grouping',
                'context': 'suspicious-activity', 'allow_custom': True
            }
        )
        self._handle_analyst_data(report_args)
        report_args['object_refs'] = self.object_refs
        grouping = Grouping(**report_args)
        return grouping

    ############################################################################
    #                       ATTRIBUTES PARSING FUNCTIONS                       #
    ############################################################################

    def _parse_attachment_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        artifact_id = f"artifact--{attribute['uuid']}"
        data = attribute['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        objects = [
            File(
                id=f"file--{attribute['uuid']}",
                name=attribute['value'], content_ref=artifact_id
            ),
            Artifact(id=artifact_id, payload_bin=data)
        ]
        return self._handle_attribute_observable(attribute, objects)

    def _parse_autonomous_system_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        AS_object = AutonomousSystem(
            id=f"autonomous-system--{attribute['uuid']}",
            number=self._parse_AS_value(attribute['value'])
        )
        return self._handle_attribute_observable(attribute, [AS_object])

    def _parse_domain_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        domain_object = DomainName(
            id=f"domain-name--{attribute['uuid']}", value=attribute['value']
        )
        return self._handle_attribute_observable(attribute, [domain_object])

    def _parse_domain_ip_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        for separator in self.composite_separators:
            if separator in attribute['value']:
                domain, ip = attribute['value'].split(separator)
                address_type = self._get_address_type(ip)
                address_id = f"{address_type._type}--{attribute['uuid']}"
                objects = [
                    DomainName(
                        id=f"domain-name--{attribute['uuid']}",
                        value=domain, resolves_to_refs=[address_id]
                    ),
                    address_type(id=address_id, value=ip)
                ]
                return self._handle_attribute_observable(attribute, objects)

    def _parse_email_attachment_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        file_id = f"file--{attribute['uuid']}"
        value = attribute['value']
        objects = [
            EmailMessage(
                id=f"email-message--{attribute['uuid']}", is_multipart=True,
                body_multipart=[
                    EmailMIMEComponent(
                        content_disposition=f"attachment; filename='{value}'",
                        body_raw_ref=file_id
                    )
                ]
            ),
            self._create_file(file_id, value)
        ]
        return self._handle_attribute_observable(attribute, objects)

    def _parse_email_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        address_object = self._create_email_address(
            f"email-addr--{attribute['uuid']}", attribute['value']
        )
        return self._handle_attribute_observable(attribute, [address_object])

    def _parse_email_body_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        message_object = EmailMessage(
            id=f"email-message--{attribute['uuid']}",
            is_multipart=False, body=attribute['value']
        )
        return self._handle_attribute_observable(attribute, [message_object])

    def _parse_email_destination_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        address_id = f"email-addr--{attribute['uuid']}"
        objects = [
            EmailMessage(
                id=f"email-message--{attribute['uuid']}",
                is_multipart=False, to_refs=[address_id]
            ),
            self._create_email_address(address_id, attribute['value'])
        ]
        return self._handle_attribute_observable(attribute, objects)

    def _parse_email_header_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        message_object = EmailMessage(
            id=f"email-message--{attribute['uuid']}",
            is_multipart=False, received_lines=[attribute['value']]
        )
        return self._handle_attribute_observable(attribute, [message_object])

    def _parse_email_message_id_attribute(
            self, attribute: MISPAttribute | dict):
        message_object = EmailMessage(
            id=f"email-message--{attribute['uuid']}",
            is_multipart=False, message_id=attribute['value']
        )
        observed_data = self._handle_attribute_observable(attribute, [message_object])
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            pattern = f"[email-message:message_id = '{value}']"
            indicator = self._handle_attribute_indicator(attribute, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_email_reply_to_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        message_object = EmailMessage(
            id=f"email-message--{attribute['uuid']}", is_multipart=False,
            additional_header_fields={"Reply-To": attribute['value']}
        )
        return self._handle_attribute_observable(attribute, [message_object])

    def _parse_email_source_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        address_id = f"email-addr--{attribute['uuid']}"
        objects = [
            EmailMessage(
                id=f"email-message--{attribute['uuid']}",
                is_multipart=False, from_ref=address_id
            ),
            self._create_email_address(address_id, attribute['value'])
        ]
        return self._handle_attribute_observable(attribute, objects)

    def _parse_email_subject_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        message_object = EmailMessage(
            id=f"email-message--{attribute['uuid']}",
            is_multipart=False, subject=attribute['value']
        )
        return self._handle_attribute_observable(attribute, [message_object])

    def _parse_email_x_mailer_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        message_object = EmailMessage(
            id=f"email-message--{attribute['uuid']}", is_multipart=False,
            additional_header_fields={"X-Mailer": attribute['value']}
        )
        return self._handle_attribute_observable(attribute, [message_object])

    def _parse_filename_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        file_object = self._create_file(
            f"file--{attribute['uuid']}", attribute['value']
        )
        return self._handle_attribute_observable(attribute, [file_object])

    def _parse_github_username_attribute(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        account_object = UserAccount(
            id=f"user-account--{attribute['uuid']}",
            account_type='github', account_login=attribute['value']
        )
        observed_data = self._handle_attribute_observable(attribute, [account_object])
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            indicator = self._parse_github_username_attribute_indicator(attribute)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_hash_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        hash_type = self._define_hash_type(attribute['type'])
        if not self._check_hash_value(hash_type, attribute['value']):
            raise InvalidHashValueError(
                f"Invalid {hash_type} hash value: {attribute['value']}"
            )
        file_args = {
            'id': f"file--{attribute['uuid']}",
            'hashes': {hash_type: attribute['value']}
        }
        if hash_type not in HASHING_ALGORITHM:
            file_args['allow_custom'] = True
        file_object = File(**file_args)
        return self._handle_attribute_observable(attribute, [file_object])

    def _parse_hash_composite_attribute_observable(
            self, attribute: MISPAttribute | dict,
            hash_type: Optional[str] = None) -> ObservedData:
        file_args = {
            'id': f"file--{attribute['uuid']}"
        }
        for separator in self.composite_separators:
            if separator in attribute['value']:
                if hash_type is None:
                    hash_type = attribute['type'].split('|')[1]
                hash_type = self._define_hash_type(hash_type)
                filename, hash_value = attribute['value'].split(separator)
                if not self._check_hash_value(hash_type, hash_value):
                    raise InvalidHashValueError(
                        f'Invalid {hash_type} hash value: {hash_value}'
                    )
                file_args.update(
                    {'name': filename, 'hashes': {hash_type: hash_value}}
                )
                if hash_type not in HASHING_ALGORITHM:
                    file_args['allow_custom'] = True
                break
        else:
            self._composite_attribute_value_warning(
                attribute['type'], attribute['value']
            )
            file_args['name'] = attribute['value']
        file_object = File(**file_args)
        return self._handle_attribute_observable(attribute, [file_object])

    def _parse_hostname_port_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        for separator in self.composite_separators:
            if separator in attribute['value']:
                hostname, port = attribute['value'].split(separator)
                domain_id = f"domain-name--{attribute['uuid']}"
                objects = [
                    DomainName(id=domain_id, value=hostname),
                    NetworkTraffic(
                        id=f"network-traffic--{attribute['uuid']}",
                        dst_port=port, dst_ref=domain_id, protocols=['tcp']
                    )
                ]
                return self._handle_attribute_observable(attribute, objects)

    def _parse_ip_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        address_type = self._get_address_type(attribute['value'])
        address_id = f"{address_type._type}--{attribute['uuid']}"
        ip_type = attribute['type'].split('-')[1]
        network_traffic_args = {
            'id': f"network-traffic--{attribute['uuid']}",
            f'{ip_type}_ref': address_id, 'protocols': ['tcp']
        }
        objects = [
            NetworkTraffic(**network_traffic_args),
            address_type(id=address_id, value=attribute['value'])
        ]
        return self._handle_attribute_observable(attribute, objects)

    def _parse_ip_port_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        for separator in self.composite_separators:
            if separator in attribute['value']:
                ip_value, port_value = attribute['value'].split(separator)
                address_type = self._get_address_type(ip_value)
                address_id = f"{address_type._type}--{attribute['uuid']}"
                ip_type = attribute['type'].split('|')[0].split('-')[1]
                network_traffic_args = {
                    'id': f"network-traffic--{attribute['uuid']}",
                    f'{ip_type}_ref': address_id,
                    f'{ip_type}_port': port_value,
                    'protocols': ['tcp']
                }
                objects = [
                    NetworkTraffic(**network_traffic_args),
                    address_type(id=address_id, value=ip_value)
                ]
                return self._handle_attribute_observable(attribute, objects)

    def _parse_mac_address_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        mac_address_object = MACAddress(
            id=f"mac-addr--{attribute['uuid']}",
            value=attribute['value'].lower()
        )
        return self._handle_attribute_observable(attribute, [mac_address_object])

    def _parse_malware_sample_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        artifact_id = f"artifact--{attribute['uuid']}"
        file_args = {
            'id': f"file--{attribute['uuid']}",
            'content_ref': artifact_id
        }
        for separator in self.composite_separators:
            if separator in attribute['value']:
                filename, hash_value = attribute['value'].split(separator)
                if not self._check_hash_value('MD5', hash_value):
                    raise InvalidHashValueError(
                        f'Invalid MD5 hash value: {hash_value}'
                    )
                file_args.update(
                    {'name': filename, 'hashes': {'MD5': hash_value}}
                )
                break
        else:
            self._composite_attribute_value_warning(
                attribute['type'], attribute['value']
            )
            file_args['name'] = attribute['value']
        data = attribute['data']
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        objects = [
            File(**file_args),
            self._create_artifact(artifact_id, data, malware_sample=True)
        ]
        return self._handle_attribute_observable(attribute, objects)

    def _parse_mutex_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        mutex_object = Mutex(
            id=f"mutex--{attribute['uuid']}", name=attribute['value']
        )
        return self._handle_attribute_observable(attribute, [mutex_object])

    def _parse_patterning_language_attribute(
            self, attribute: MISPAttribute | dict):
        indicator = self._handle_attribute_indicator(
            attribute, f"[{attribute['value']}]", standalone=True,
            pattern_type=attribute['type']
        )
        self._handle_attribute_analyst_fields(attribute, indicator)

    def _parse_regkey_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        regkey_object = WindowsRegistryKey(
            id=f"windows-registry-key--{attribute['uuid']}",
            key=attribute['value'].strip()
        )
        return self._handle_attribute_observable(attribute, [regkey_object])

    def _parse_regkey_value_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        key, value = attribute['value'].split('|')
        regkey_object = WindowsRegistryKey(
            id=f"windows-registry-key--{attribute['uuid']}",
            key=key.strip(),
            values=[WindowsRegistryValueType(data=value.strip())]
        )
        return self._handle_attribute_observable(attribute, [regkey_object])

    def _parse_url_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        url_object = URL(
            id=f"url--{attribute['uuid']}", value=attribute['value']
        )
        return self._handle_attribute_observable(attribute, [url_object])

    def _parse_x509_fingerprint_attribute_observable(
            self, attribute: MISPAttribute | dict) -> ObservedData:
        hash_type = self._define_hash_type(attribute['type'].split('-')[-1])
        if not self._check_hash_value(hash_type, attribute['value']):
            raise InvalidHashValueError(
                f"Invalid {hash_type} hash value: {attribute['value']}"
            )
        x509_object = X509Certificate(
            id=f"x509-certificate--{attribute['uuid']}",
            hashes={hash_type: attribute['value']}
        )
        return self._handle_attribute_observable(attribute, [x509_object])

    ############################################################################
    #                      MISP OBJECTS PARSING FUNCTIONS                      #
    ############################################################################

    @staticmethod
    def _extract_multiple_object_attributes_with_uuid_and_data(
            attributes: list, with_uuid: tuple = (),
            with_data: tuple = ()) -> dict:
        attributes_dict = defaultdict(list)
        for attribute in attributes:
            relation = attribute['object_relation']
            if relation not in with_uuid and relation not in with_data:
                attributes_dict[relation].append(attribute['value'])
                continue
            value = [attribute['value']]
            if relation in with_data and attribute.get('data'):
                value.append(attribute['data'])
            if relation in with_uuid:
                value.append(attribute['uuid'])
            attributes_dict[relation].append(tuple(value))
        return attributes_dict

    def _handle_file_observable_object(self, args: dict) -> list:
        return [self._create_file_object(args)]

    def _handle_file_observable_objects(self, args: dict, objects: list):
        objects.insert(0, self._create_file_object(args))

    def _parse_account_object_observable(
            self, misp_object: MISPObject | dict,
            account_type: str) -> ObservedData:
        account_args = self._parse_account_args(
            misp_object['Attribute'], account_type
        )
        account_args['id'] = self._parse_stix_object_id(
            'object', 'user-account', misp_object
        )
        account_object = UserAccount(**account_args)
        return self._handle_object_observable(misp_object, [account_object])

    def _parse_account_object_with_attachment_observable(
            self, misp_object: MISPObject | dict,
            account_type: str) -> ObservedData:
        account_args = self._parse_account_with_attachment_args(
            misp_object['Attribute'], account_type
        )
        account_args['id'] = self._parse_stix_object_id(
            'object', 'user-account', misp_object
        )
        account_object = UserAccount(**account_args)
        return self._handle_object_observable(misp_object, [account_object])

    def _parse_android_app_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        software_args = self._parse_android_app_args(misp_object['Attribute'])
        software_args['id'] = self._parse_stix_object_id(
            'object', 'software', misp_object
        )
        software_object = Software(**software_args)
        return self._handle_object_observable(misp_object, [software_object])

    def _parse_annotation_object(self, misp_object: MISPObject | dict):
        object_refs: dict[str, None] = {}
        for reference in misp_object['ObjectReference']:
            for object_ref in self.object_refs:
                object_type, object_id = object_ref.split('--')
                if object_type not in _NOTE_REFERENCE_TYPES:
                    continue
                if object_id == reference['referenced_uuid']:
                    object_refs[object_ref] = None
        if not object_refs:
            return self._parse_custom_object(misp_object)
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_data(
                misp_object['Attribute'],
                with_data=self._mapping.annotation_data_fields()
            ),
            self._mapping.annotation_single_fields()
        )
        if not attributes.get('text'):
            # `Note.content` is required in STIX 2.1; without a `text`
            # attribute the object cannot be represented as a `Note`.
            return self._parse_custom_object(misp_object)
        note_id = self._parse_stix_object_id('object', 'note', misp_object)
        timestamp = self._parse_timestamp_value(misp_object)
        note_args = {
            'id': note_id, 'created': timestamp, 'modified': timestamp,
            'labels': self._create_object_labels(misp_object),
            'object_refs': list(object_refs), **self.shared_args
        }
        markings = self._handle_object_tags_and_galaxies(
            misp_object, note_args
        )
        if markings:
            self._handle_markings(note_args, markings)
        note_args['content'] = attributes.pop('text')
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties_with_data(
                note_args, attributes, 'annotation'
            )
        note = self._create_note(note_args)
        getattr(self, self._results_handling_method)(note)
        self._handle_object_analyst_fields(misp_object, note)

    def _parse_asn_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        as_args = self._parse_AS_args(misp_object)
        as_args['id'] = self._parse_stix_object_id(
            'object', 'autonomous-system', misp_object
        )
        AS_object = AutonomousSystem(**as_args)
        return self._handle_object_observable(misp_object, [AS_object])

    def _parse_cpe_asset_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        software_args = self._parse_cpe_asset_args(misp_object['Attribute'])
        software_args['id'] = self._parse_stix_object_id(
            'object', 'software', misp_object
        )
        software_object = Software(**software_args)
        return self._handle_object_observable(misp_object, [software_object])

    def _parse_credential_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        credential_args = self._parse_credential_args(misp_object['Attribute'])
        credential_args['id'] = self._parse_stix_object_id(
            'object', 'user-account', misp_object
        )
        user_object = UserAccount(**credential_args)
        return self._handle_object_observable(misp_object, [user_object])

    def _parse_crs_rule_object(self, misp_object: MISPObject | dict):
        indicator_args = {}
        custom_fields = defaultdict(list)
        references = []
        for attribute in misp_object["Attribute"]:
            relation = attribute["object_relation"]
            value = attribute["value"]
            if relation == "reference":
                reference = {"source_name": "url", "url": value}
                if attribute.get("comment"):
                    reference["description"] = attribute["comment"]
                references.append(reference)
                continue
            feature = self._mapping.crs_rule_object_mapping(relation)
            if feature is not None and feature not in indicator_args:
                if relation == "raw-rule":
                    indicator_args["pattern_type"] = "crs"
                indicator_args[feature] = value
            else:
                custom_fields[relation].append(value)
        if references:
            indicator_args["external_references"] = references
        if custom_fields:
            self._handle_observable_multiple_properties(
                indicator_args, custom_fields
            )
        self._handle_patterning_object_indicator(misp_object, indicator_args)

    def _parse_custom_object(self, misp_object: MISPObject | dict):
        # A `misp-object` holds one attribute at least: an object whose
        # attributes all failed validation has nothing for it to carry
        if not misp_object['Attribute']:
            self._object_without_attributes_error(misp_object)
            return
        super()._parse_custom_object(misp_object)

    def _parse_artifact_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        attributes = self._extract_multiple_object_attributes_with_data(
            misp_object['Attribute'],
            with_data=self._mapping.artifact_data_fields()
        )
        artifact_args = {
            'id': self._parse_stix_object_id('object', 'artifact', misp_object),
            **self._parse_artifact_args(attributes)
        }
        for feature in ('encryption_algorithm', 'decryption_key'):
            if attributes.get(feature):
                artifact_args[feature] = self._select_single_feature(
                    attributes, feature
                )
        if attributes:
            self._handle_observable_multiple_properties_with_data(
                artifact_args, attributes, 'artifact'
            )
        return self._handle_object_observable(
            misp_object, [Artifact(**artifact_args)]
        )

    def _parse_directory_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        directory_args = {
            'id': self._parse_stix_object_id(
                'object', 'directory', misp_object
            ),
            **self._parse_directory_args(
                *self._split_single_field_values(
                    self._extract_multiple_object_attributes(
                        misp_object['Attribute']
                    )
                )
            )
        }
        return self._handle_object_observable(
            misp_object, [Directory(**directory_args)]
        )

    def _parse_directory_ref(
            self, file_args: dict, objects: list, value: str, uuid: str):
        directory_id = self._parse_stix_object_id(
            'attribute', 'directory', {'uuid': uuid}
        )
        directory = Directory(id=directory_id, path=value)
        objects.append(directory)
        file_args['parent_directory_ref'] = directory_id

    def _parse_domain_ip_object_custom(
            self, misp_object: MISPObject | dict) -> ObservedData:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_uuid(
                misp_object['Attribute'], with_uuid=('ip',)
            ),
            self._mapping.domain_ip_single_fields(), with_uuid=('ip',)
        )
        observables, resolves_to_refs = self._parse_domainip_ip_attributes(
            attributes
        )
        domain_args = {
            'resolves_to_refs': resolves_to_refs,
            'id': self._parse_stix_object_id(
                'object', 'domain-name', misp_object
            )
        }
        domain_args.update(self._parse_domain_args(attributes, repeated))
        observables.insert(0, DomainName(**domain_args))
        return self._handle_object_observable(misp_object, observables)

    def _parse_domain_ip_object_standard(
            self, misp_object: MISPObject | dict) -> ObservedData:
        standard_fields = self._mapping.domain_ip_standard_fields()
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_uuid(
                misp_object['Attribute'], with_uuid=standard_fields
            ),
            self._mapping.domain_ip_single_fields(), with_uuid=standard_fields
        )
        observables, resolves_to_refs = self._parse_domainip_ip_attributes(
            attributes
        )
        if attributes.get('hostname'):
            value, uuid = attributes['hostname']
            domain_args = {
                'id': f'domain-name--{uuid}', 'value': value,
                'resolves_to_refs': resolves_to_refs
            }
            # The hostname is the one relation of a standard domain-ip that
            # holds one value
            if repeated:
                self._handle_observable_multiple_properties(
                    domain_args, repeated
                )
            observables.append(DomainName(**domain_args))
        if attributes.get('domain'):
            for domain in attributes['domain']:
                value, uuid = domain
                domain_args = {
                    'id': f'domain-name--{uuid}', 'value': value,
                    'resolves_to_refs': resolves_to_refs
                }
                observables.append(DomainName(**domain_args))
        return self._handle_object_observable(misp_object, observables)

    def _parse_domainip_ip_attributes(self, attributes: dict) -> tuple:
        observable_objects = []
        resolves_to_refs = []
        if attributes.get('ip'):
            for ip_value, uuid in attributes.pop('ip'):
                address_type = self._get_address_type(ip_value)
                address_id = f'{address_type._type}--{uuid}'
                observable_objects.append(
                    address_type(id=address_id, value=ip_value)
                )
                resolves_to_refs.append(address_id)
        return observable_objects, resolves_to_refs

    def _parse_email_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        attributes = self._extract_multiple_object_attributes_with_uuid_and_data(
            misp_object['Attribute'],
            with_uuid=self._mapping.email_uuid_fields(),
            with_data=self._mapping.email_data_fields()
        )
        objects = []
        email_message_args: defaultdict = defaultdict(dict)
        email_message_args['is_multipart'] = False
        if attributes.get('from'):
            display_names = self._parse_email_display_names(attributes, 'from')
            value, uuid = self._select_single_feature(attributes, 'from')
            address_id = f'email-addr--{uuid}'
            email_address = self._create_email_address(
                address_id, value, display_name=display_names.get(value)
            )
            objects.append(email_address)
            email_message_args['from_ref'] = address_id
        for feature in ('to', 'cc', 'bcc'):
            if attributes.get(feature):
                display_names = self._parse_email_display_names(
                    attributes, feature
                )
                references = []
                for value, uuid in attributes.pop(feature):
                    address_id = f'email-addr--{uuid}'
                    email_address = self._create_email_address(
                        address_id, value, display_name=display_names.get(value)
                    )
                    objects.append(email_address)
                    references.append(address_id)
                email_message_args[f'{feature}_refs'] = references
        if any(key in attributes for key in self._mapping.email_data_fields()):
            body_multipart = []
            for feature in self._mapping.email_data_fields():
                if not attributes.get(feature):
                    continue
                for attribute in attributes.pop(feature):
                    if len(attribute) == 3:
                        value, data, uuid = attribute
                        if not isinstance(data, str):
                            data = b64encode(data.getvalue()).decode()
                        object_id = f'artifact--{uuid}'
                        objects.append(
                            self._create_artifact(
                                object_id, data, filename=value
                            )
                        )
                    else:
                        value, uuid = attribute
                        object_id = f'file--{uuid}'
                        objects.append(self._create_file(object_id, value))
                    body_multipart.append(
                        {
                            'content_disposition': f"{feature}; filename='{value}'",
                            'body_raw_ref': object_id
                        }
                    )
            if body_multipart:
                email_message_args.update(
                    {'body_multipart': body_multipart, 'is_multipart': True}
                )
        if attributes:
            if attributes.get('from'):
                attributes['from'] = [
                    value[0] for value in attributes.pop('from')
                ]
            email_message_args.update(self._parse_email_args(attributes))
        email_message_args['id'] = self._parse_stix_object_id(
            'object', 'email-message', misp_object
        )
        objects.insert(0, EmailMessage(**email_message_args))
        return self._handle_object_observable(misp_object, objects)

    def _parse_file_observable_object(
            self, misp_object: MISPObject | dict) -> tuple:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_uuid_and_data(
                misp_object['Attribute'],
                with_uuid=self._mapping.file_uuid_fields(),
                with_data=self._mapping.file_data_fields()
            ),
            self._mapping.file_single_fields(),
            with_uuid=self._mapping.file_uuid_fields()
        )
        objects: list = []
        file_args: defaultdict = defaultdict(dict)
        attachments: tuple = ()
        if attributes.get('path'):
            self._parse_directory_ref(
                file_args, objects, *self._select_single_feature(
                    attributes, 'path'
                )
            )
        if attributes.get('malware-sample'):
            value = self._select_single_feature(attributes, 'malware-sample')
            if len(value) == 3:
                value, data, uuid = value
                artifact_id = f'artifact--{uuid}'
                try:
                    args = self._parse_malware_sample_args(value, data)
                except InvalidHashValueError:
                    self._invalid_object_hash_value_error('MD5', misp_object)
                    args = self._parse_malware_sample_custom_args(value, data)
                args['id'] = artifact_id
                objects.append(Artifact(**args))
                file_args['content_ref'] = artifact_id
            else:
                # The leftovers write it in the MISP property extension,
                # next to its further values
                attributes['malware-sample'] = value[0]
            if attributes.get('attachment'):
                # Without its uuid, as its further values come: a value with
                # no data would otherwise carry the uuid as its data
                attachments = (
                    self._value_without_uuid(
                        self._select_single_feature(attributes, 'attachment')
                    ),
                    *repeated.pop('attachment', [])
                )
        elif attributes.get('attachment'):
            value = self._select_single_feature(attributes, 'attachment')
            if len(value) == 3:
                filename, data, uuid = value
                args = self._create_attachment_args(filename, data)
                artifact_id = f'artifact--{uuid}'
                args['id'] = artifact_id
                objects.append(Artifact(**args))
                file_args['content_ref'] = artifact_id
            else:
                # The leftovers write it in the MISP property extension,
                # next to its further values
                attributes['attachment'] = value[0]
        if attributes or repeated:
            file_args.update(
                self._parse_file_args(
                    attributes, repeated,
                    {'uuid': misp_object['uuid'], 'name': misp_object['name']}
                )
            )
        if attachments:
            # The attachment shares the MISP property extension with the
            # leftovers: written once their body is in place, not replaced
            # by it
            self._parse_custom_attachment(file_args, *attachments)
        file_args['id'] = self._parse_stix_object_id(
            'object', 'file', misp_object
        )
        return file_args, objects

    def _parse_geolocation_object(self, misp_object: MISPObject | dict):
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(misp_object['Attribute'])
        )
        non_canonical = self._pop_non_canonical_floats(
            attributes, ('latitude', 'longitude', 'accuracy-radius'),
            misp_object
        )
        if 'latitude' in non_canonical or 'longitude' in non_canonical:
            # stix2 refuses a coordinate without its other half, and a
            # location with no place left: the object then goes out whole as
            # the custom object, before any of its galaxies is written
            for half in ('latitude', 'longitude'):
                if half in attributes:
                    non_canonical[half] = attributes.pop(half)
            if not (attributes.get('countrycode') or attributes.get('region')):
                raise _UnbuildableRecordError('Location with no place left')
        location_id = self._parse_stix_object_id(
            'object', 'location', misp_object
        )
        timestamp = self._parse_timestamp_value(misp_object)
        location_args = {
            'id': location_id, 'created': timestamp, 'modified': timestamp,
            'labels': self._create_object_labels(misp_object),
            **self.shared_args
        }
        if misp_object.get('comment'):
            location_args['description'] = misp_object['comment']
        markings = self._handle_object_tags_and_galaxies(
            misp_object, location_args
        )
        if markings:
            self._handle_markings(location_args, markings)
        if (attributes.get('accuracy-radius') and attributes.get('latitude')
                and attributes.get('longitude')):
            # A radius in kilometres too large for a float in metres stays
            # custom, as MISP spelled it
            precision = float(attributes['accuracy-radius']) * 1000
            if isfinite(precision):
                location_args['precision'] = precision
                del attributes['accuracy-radius']
        for key, feature in self._mapping.geolocation_object_mapping().items():
            if attributes.get(key):
                location_args[feature] = attributes.pop(key)
        self._restore_non_canonical_numbers(attributes, non_canonical)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_properties(location_args, attributes)
        location = self._create_location(location_args)
        getattr(self, self._results_handling_method)(location)
        self._handle_object_analyst_fields(misp_object, location)

    def _parse_http_request_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_uuid(
                misp_object['Attribute'],
                with_uuid=self._mapping.http_request_uuid_fields()
            ),
            self._mapping.http_request_single_fields(),
            with_uuid=self._mapping.http_request_uuid_fields()
        )
        network_traffic_args = {
            'id': self._parse_stix_object_id(
                'object', 'network-traffic', misp_object
            )
        }
        objects = []
        for feature in ('ip-src', 'ip-dst'):
            if attributes.get(feature):
                ip_value, uuid = attributes.pop(feature)
                address_type = self._get_address_type(ip_value)
                address_id = f'{address_type._type}--{uuid}'
                objects.append(address_type(id=address_id, value=ip_value))
                ref_type = 'src_ref' if feature == 'ip-src' else 'dst_ref'
                network_traffic_args[ref_type] = address_id
        if attributes.get('host'):
            value, uuid = attributes.pop('host')
            domain_id = f'domain-name--{uuid}'
            domain_args = {'id': domain_id, 'value': value}
            if 'dst_ref' in network_traffic_args:
                domain_args['resolves_to_refs'] = [
                    network_traffic_args['dst_ref']
                ]
            else:
                network_traffic_args['dst_ref'] = domain_id
            objects.append(DomainName(**domain_args))
        network_traffic_args.update(
            self._parse_http_request_args(attributes, repeated)
        )
        objects.insert(0, NetworkTraffic(**network_traffic_args))
        return self._handle_object_observable(misp_object, objects)

    def _parse_identity_object(self, misp_object: MISPObject | dict):
        identity_args, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(misp_object['Attribute']),
            self._mapping.identity_single_fields()
        )
        if repeated:
            self._handle_observable_multiple_properties(
                identity_args, repeated
            )
        self._handle_non_indicator_object(
            misp_object, identity_args, 'identity'
        )

    def _parse_hashlookup_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(misp_object['Attribute'])
        )
        file_args = {
            'id': self._parse_stix_object_id('object', 'file', misp_object),
            **self._parse_hashlookup_args(attributes, repeated, misp_object)
        }
        return self._handle_object_observable(misp_object, [File(**file_args)])

    def _parse_image_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_uuid_and_data(
                misp_object['Attribute'],
                with_uuid=self._mapping.image_uuid_fields(),
                with_data=self._mapping.image_data_fields()
            ),
            self._mapping.image_single_fields(),
            with_uuid=self._mapping.image_uuid_fields()
        )
        artifact_args = self._parse_image_args(attributes)
        file_args = {
            'id': self._parse_stix_object_id('object', 'file', misp_object)
        }
        if attributes.get('filename'):
            file_args['name'] = self._select_single_feature(
                attributes, 'filename'
            )
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties_with_data(
                file_args, attributes, 'image'
            )
        if artifact_args is not None:
            file_args['content_ref'] = artifact_args['id']
            objects = [File(**file_args), Artifact(**artifact_args)]
            return self._handle_object_observable(misp_object, objects)
        return self._handle_object_observable(misp_object, [File(**file_args)])

    def _parse_ip_port_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_uuid(
                misp_object['Attribute'],
                with_uuid=self._mapping.ip_port_uuid_fields()
            ),
            self._mapping.ip_port_single_fields(),
            with_uuid=self._mapping.ip_port_uuid_fields()
        )
        protocols: dict[str, None] = {}
        network_traffic_args = {
            'id': self._parse_stix_object_id(
                'object', 'network-traffic', misp_object
            )
        }
        objects = []
        for feature in ('ip-src', 'ip-dst', 'ip'):
            if attributes.get(feature):
                ref_type = 'src_ref' if feature == 'ip-src' else 'dst_ref'
                if ref_type not in network_traffic_args:
                    ip_value, uuid = self._select_single_feature(
                        attributes, feature
                    )
                    if attributes.get(feature):
                        attributes[feature] = [
                            value[0] for value in attributes.pop(feature)
                        ]
                    address_type = self._get_address_type(ip_value)
                    address_id = f'{address_type._type}--{uuid}'
                    objects.append(address_type(id=address_id, value=ip_value))
                    network_traffic_args[ref_type] = address_id
                    protocols[address_type._type.split('-')[0]] = None
                else:
                    attributes[feature] = [
                        value[0] for value in attributes.pop(feature)
                    ]
        if attributes or repeated:
            network_traffic_args.update(
                self._parse_ip_port_args(
                    attributes, repeated, protocols, misp_object
                )
            )
        else:
            network_traffic_args['protocols'] = (
                list(protocols) if protocols else ['tcp']
            )
        objects.insert(0, NetworkTraffic(**network_traffic_args))
        return self._handle_object_observable(misp_object, objects)

    def _parse_lnk_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_uuid_and_data(
                misp_object['Attribute'],
                with_uuid=self._mapping.lnk_uuid_fields(),
                with_data=self._mapping.lnk_data_fields()
            ),
            self._mapping.lnk_single_fields(),
            with_uuid=self._mapping.lnk_uuid_fields()
        )
        objects: list = []
        file_args = {'id': f"file--{misp_object['uuid']}"}
        if attributes.get('path'):
            self._parse_directory_ref(
                file_args, objects, *self._select_single_feature(
                    attributes, 'path'
                )
            )
        elif attributes.get('fullpath'):
            self._parse_directory_ref(
                file_args, objects, *self._select_single_feature(
                    attributes, 'fullpath'
                )
            )
        if attributes.get('malware-sample'):
            value = self._select_single_feature(attributes, 'malware-sample')
            if len(value) == 3:
                value, data, uuid = value
                artifact_id = f'artifact--{uuid}'
                try:
                    args = self._parse_malware_sample_args(value, data)
                except InvalidHashValueError:
                    self._invalid_object_hash_value_error('MD5', misp_object)
                    args = self._parse_malware_sample_custom_args(value, data)
                args['id'] = artifact_id
                objects.append(Artifact(**args))
                file_args['content_ref'] = artifact_id
            else:
                # The leftovers write it in the MISP property extension,
                # next to its further values
                attributes['malware-sample'] = value[0]
        file_args.update(
            self._parse_lnk_args(
                attributes, repeated,
                {'uuid': misp_object['uuid'], 'name': misp_object['name']}
            )
        )
        objects.insert(0, self._create_file_object(file_args))
        return self._handle_object_observable(misp_object, objects)

    def _parse_malware_analysis_object(self, misp_object: MISPObject | dict):
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(misp_object['Attribute'])
        )
        mapping = self._mapping.malware_analysis_object_mapping
        analysis_args = {
            feature: attributes.pop(key)
            for key, feature in mapping().items()
            if key in attributes
        }
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_properties(analysis_args, attributes)
        self._handle_non_indicator_object(
            misp_object, analysis_args, 'malware-analysis'
        )

    def _parse_mutex_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        mutex_args = self._parse_mutex_args(misp_object['Attribute'])
        mutex_args['id'] = self._parse_stix_object_id(
            'object', 'mutex', misp_object
        )
        return self._handle_object_observable(misp_object, [Mutex(**mutex_args)])

    def _parse_netflow_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_uuid(
                misp_object['Attribute'],
                with_uuid=self._mapping.netflow_uuid_fields()
            ),
            with_uuid=self._mapping.netflow_uuid_fields()
        )
        non_canonical = self._pop_netflow_non_canonical_AS(
            attributes, misp_object
        )
        network_traffic_args = {
            'id': self._parse_stix_object_id(
                'object', 'network-traffic', misp_object
            )
        }
        objects = []
        for ref_type in ('src', 'dst'):
            if attributes.get(f'ip-{ref_type}'):
                ip_value, uuid = attributes.pop(f'ip-{ref_type}')
                address_type = self._get_address_type(ip_value)
                address_id = f'{address_type._type}--{uuid}'
                if attributes.get(f'{ref_type}-as'):
                    as_value, uuid = attributes.pop(f'{ref_type}-as')
                    as_id = f'autonomous-system--{uuid}'
                    objects.extend(
                        (
                            address_type(
                                id=address_id, value=ip_value,
                                belongs_to_refs=[as_id]
                            ),
                            AutonomousSystem(
                                id=as_id, number=self._parse_AS_value(as_value)
                            )
                        )

                    )
                else:
                    objects.append(address_type(id=address_id, value=ip_value))
                network_traffic_args[f'{ref_type}_ref'] = address_id
            elif attributes.get(f'{ref_type}-as'):
                attribute = attributes.pop(f'{ref_type}-as')
                attributes[f'{ref_type}-as'] = attribute[0]
        self._restore_non_canonical_numbers(attributes, non_canonical)
        network_traffic_args.update(
            self._parse_netflow_args(attributes, repeated, misp_object)
        )
        objects.insert(0, NetworkTraffic(**network_traffic_args))
        return self._handle_object_observable(misp_object, objects)

    def _parse_network_connection_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_uuid(
                misp_object['Attribute'],
                with_uuid=self._mapping.network_traffic_uuid_fields()
            ),
            with_uuid=self._mapping.network_traffic_uuid_fields()
        )
        network_traffic_args, objects = self._parse_network_references(
            attributes
        )
        network_traffic_args.update(
            self._parse_network_connection_args(
                attributes, repeated, misp_object
            )
            if attributes or repeated else {'protocols': ['tcp']}
        )
        network_traffic_args['id'] = self._parse_stix_object_id(
            'object', 'network-traffic', misp_object
        )
        objects.insert(0, NetworkTraffic(**network_traffic_args))
        return self._handle_object_observable(misp_object, objects)

    def _parse_network_references(self, attributes: dict) -> tuple:
        network_traffic_args = {}
        objects = []
        for feature in ('src', 'dst'):
            hostname = f'hostname-{feature}'
            if attributes.get(f'ip-{feature}'):
                value, uuid = attributes.pop(f'ip-{feature}')
                address_type = self._get_address_type(value)
                address_id = f'{address_type._type}--{uuid}'
                objects.append(address_type(id=address_id, value=value))
                network_traffic_args[f'{feature}_ref'] = address_id
                if attributes.get(hostname):
                    attributes[hostname] = attributes.pop(hostname)[0]
                continue
            if attributes.get(hostname):
                value, uuid = attributes.pop(hostname)
                domain_id = f'domain-name--{uuid}'
                objects.append(DomainName(id=domain_id, value=value))
                network_traffic_args[f'{feature}_ref'] = domain_id
        return network_traffic_args, objects

    def _parse_network_socket_object(
            self, misp_object: MISPObject | dict):
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_uuid(
                misp_object['Attribute'],
                with_uuid=self._mapping.network_traffic_uuid_fields()
            ),
            self._mapping.network_socket_single_fields(),
            with_uuid=self._mapping.network_traffic_uuid_fields()
        )
        network_traffic_args, objects = self._parse_network_references(
            attributes
        )
        network_traffic_args.update(
            self._parse_network_socket_args(attributes, repeated, misp_object)
            if attributes or repeated else {'protocols': ['tcp']}
        )
        network_traffic_args['id'] = self._parse_stix_object_id(
            'object', 'network-traffic', misp_object
        )
        objects.insert(0, NetworkTraffic(**network_traffic_args))
        observed_data = self._handle_object_observable(misp_object, objects)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            pattern = self._parse_network_socket_object_pattern(
                misp_object['Attribute']
            )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_nova_rule_object(self, misp_object: MISPObject | dict):
        indicator_args = {}
        custom_fields = defaultdict(list)
        references = []
        for attribute in misp_object['Attribute']:
            relation = attribute['object_relation']
            value = attribute['value']
            if relation == 'reference':
                reference = {'source_name': 'url', 'url': value}
                if attribute.get('comment'):
                    reference['description'] = attribute['comment']
                references.append(reference)
                continue
            feature = self._mapping.nova_rule_object_mapping(relation)
            if feature is not None and feature not in indicator_args:
                if relation == 'raw-rule':
                    indicator_args['pattern_type'] = 'nova'
                indicator_args[feature] = value
            else:
                custom_fields[relation].append(value)
        if references:
            indicator_args['external_references'] = references
        if custom_fields:
            self._handle_observable_multiple_properties(
                indicator_args, custom_fields
            )
        self._handle_patterning_object_indicator(misp_object, indicator_args)

    def _parse_process_object(self, misp_object: MISPObject | dict):
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_uuid(
                misp_object['Attribute'],
                with_uuid=self._mapping.process_uuid_fields()
            ),
            self._mapping.process_single_fields(),
            with_uuid=self._mapping.process_uuid_fields()
        )
        # The parent pid's uuid names the parent process whether its value
        # goes native or custom, so the parent id stays the same on each run
        parent_uuids = [
            attributes[feature][1]
            for feature in self._mapping.parent_process_fields()
            if attributes.get(feature)
        ]
        non_canonical = self._pop_non_canonical_integers(
            attributes, ('pid', 'parent-pid', 'child-pid'), misp_object
        )
        objects = []
        parent_attributes = self._extract_parent_process_observable_attributes(
            attributes, non_canonical
        )
        process_args = defaultdict(list)
        if parent_attributes:
            parent_args = {}
            if parent_attributes.get('parent-image'):
                filename, uuid = parent_attributes.pop('parent-image')
                image_uuid = f'file--{uuid}'
                objects.append(File(id=image_uuid, name=filename))
                parent_args['image_ref'] = image_uuid
            if parent_uuids:
                parent_args['id'] = f'process--{parent_uuids[0]}'
            parent_mapping = self._mapping.process_object_mapping('parent')
            for key, feature in parent_mapping.items():
                if parent_attributes.get(key):
                    parent_args[feature] = parent_attributes.pop(key)[0]
            if parent_attributes:
                self._handle_parent_process_properties(
                    parent_args, parent_attributes
                )
            process = Process(**parent_args)
            objects.append(process)
            process_args['parent_ref'] = process.id
        if attributes.get('child-pid'):
            for value, uuid in attributes.pop('child-pid'):
                process_id = f"process--{uuid}"
                objects.append(Process(id=process_id, pid=value))
                process_args['child_refs'].append(process_id)
        if attributes.get('image'):
            filename, uuid = attributes.pop('image')
            image_uuid = f'file--{uuid}'
            objects.append(File(id=image_uuid, name=filename))
            process_args['image_ref'] = image_uuid
        process_args.update(
            self._parse_process_args(
                attributes, 'features', non_canonical, repeated
            )
        )
        self._check_native_properties(process_args, non_canonical)
        process_args['id'] = self._parse_stix_object_id(
            'object', 'process', misp_object
        )
        objects.insert(0, Process(**process_args))
        observed_data = self._handle_object_observable(misp_object, objects)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            pattern = self._parse_process_object_pattern(
                misp_object['Attribute']
            )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_registry_key_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        registry_key_args = self._parse_registry_key_args(
            misp_object['Attribute']
        )
        registry_key_args['id'] = self._parse_stix_object_id(
            'object', 'windows-registry-key', misp_object
        )
        registry_key = WindowsRegistryKey(**registry_key_args)
        return self._handle_object_observable(misp_object, [registry_key])

    def _parse_registry_key_with_values_observable(
            self, registry_key: MISPObject | dict,
            value_objects: list) -> ObservedData:
        registry_key_args = self._parse_registry_key_with_values_args(
            registry_key, value_objects
        )
        registry_key_args['id'] = self._parse_stix_object_id(
            'object', 'windows-registry-key', registry_key
        )
        registry_key_object = WindowsRegistryKey(**registry_key_args)
        return self._handle_object_observable(
            registry_key, [registry_key_object]
        )

    def _parse_registry_key_value_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_registry_key_value_object_observable(
            misp_object
        )
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            pattern = self._parse_registry_key_value_object_pattern(misp_object)
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_registry_key_value_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        registry_key_args, rooms = self._handle_registry_key_values_args(
            [self._parse_registry_key_value_args(misp_object['Attribute'])]
        )
        self._attach_nested_rooms(registry_key_args, 'values', rooms)
        registry_key_args['id'] = self._parse_stix_object_id(
            'object', 'windows-registry-key', misp_object
        )
        registry_key = WindowsRegistryKey(**registry_key_args)
        return self._handle_object_observable(misp_object, [registry_key])

    @staticmethod
    def _parse_regkey_key_values_observable(attributes: dict) -> dict:
        registry_key_args = {}
        if attributes.get('key'):
            registry_key_args['key'] = attributes.pop('key')
        if attributes.get('last-modified'):
            modif = attributes.pop('last-modified')
            if not isinstance(modif, datetime) and not modif.endswith('Z'):
                modif = f"{modif}Z"
            registry_key_args['modified_time'] = modif
        return registry_key_args

    def _parse_regkey_key_values_pattern(
            self, attributes: dict, prefix: str) -> list:
        pattern = []
        if attributes.get('key'):
            value = self._sanitise_registry_key_value(attributes.pop('key'))
            pattern.append(f"{prefix}:key = '{value}'")
        if attributes.get('last-modified'):
            modified = self._handle_value_for_pattern(
                attributes.pop('last-modified')
            )
            pattern.append(f"{prefix}:modified_time = '{modified}'")
        return pattern

    def _parse_sigma_object(self, misp_object: MISPObject | dict):
        indicator_args = {}
        custom_fields = defaultdict(list)
        for attribute in misp_object['Attribute']:
            relation = attribute['object_relation']
            value = attribute['value']
            if relation == 'reference':
                reference = {'source_name': 'url', 'url': value}
                if attribute.get('comment'):
                    reference['description'] = attribute['comment']
                indicator_args.setdefault('external_references', []).append(
                    reference
                )
                continue
            feature = self._mapping.sigma_object_mapping(relation)
            if feature is not None and feature not in indicator_args:
                if relation == 'sigma':
                    indicator_args['pattern_type'] = attribute['type']
                indicator_args[feature] = value
            else:
                custom_fields[relation].append(value)
        if custom_fields:
            self._handle_observable_multiple_properties(
                indicator_args, custom_fields
            )
        self._handle_patterning_object_indicator(misp_object, indicator_args)

    def _parse_suricata_object(self, misp_object: MISPObject | dict):
        indicator_args = {}
        custom_fields = defaultdict(list)
        for attribute in misp_object['Attribute']:
            relation = attribute['object_relation']
            value = attribute['value']
            if relation == 'ref':
                reference = {'source_name': 'url', 'url': value}
                if attribute.get('comment'):
                    reference['description'] = attribute['comment']
                indicator_args.setdefault('external_references', []).append(
                    reference
                )
                continue
            feature = self._mapping.suricata_object_mapping(relation)
            if feature is not None and feature not in indicator_args:
                if relation == 'suricata':
                    indicator_args['pattern_type'] = attribute['type']
                indicator_args[feature] = value
            else:
                custom_fields[relation].append(value)
        if custom_fields:
            self._handle_observable_multiple_properties(
                indicator_args, custom_fields
            )
        self._handle_patterning_object_indicator(misp_object, indicator_args)

    def _parse_url_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        url_args = self._parse_url_args(misp_object['Attribute'])
        url_args['id'] = self._parse_stix_object_id(
            'object', 'url', misp_object
        )
        return self._handle_object_observable(misp_object, [URL(**url_args)])

    def _parse_user_account_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        user_account_args = self._parse_user_account_args(misp_object)
        user_account_args['id'] = self._parse_stix_object_id(
            'object', 'user-account', misp_object
        )
        user_account = UserAccount(**user_account_args)
        return self._handle_object_observable(misp_object, [user_account])

    def _parse_x509_object_observable(
            self, misp_object: MISPObject | dict) -> ObservedData:
        x509_args, non_canonical = self._parse_x509_args(misp_object)
        # A STIX 2.1 certificate is built from one native property at least
        self._check_native_properties(x509_args, non_canonical)
        x509_args['id'] = self._parse_stix_object_id(
            'object', 'x509-certificate', misp_object
        )
        x509_certificate = X509Certificate(**x509_args)
        return self._handle_object_observable(misp_object, [x509_certificate])

    def _parse_wazuh_rule_object(self, misp_object: MISPObject | dict):
        indicator_args = {}
        custom_fields = defaultdict(list)
        for attribute in misp_object['Attribute']:
            relation = attribute['object_relation']
            value = attribute['value']
            if relation == 'reference':
                reference = {'source_name': 'url', 'url': value}
                if attribute.get('comment'):
                    reference['description'] = attribute['comment']
                indicator_args.setdefault('external_references', []).append(
                    reference
                )
                continue
            feature = self._mapping.wazuh_rule_object_mapping(relation)
            if feature is not None and feature not in indicator_args:
                if relation == 'wazuh-rule':
                    indicator_args['pattern_type'] = 'wazuh'
                indicator_args[feature] = value
            else:
                custom_fields[relation].append(value)
        if custom_fields:
            self._handle_observable_multiple_properties(
                indicator_args, custom_fields
            )
        self._handle_patterning_object_indicator(misp_object, indicator_args)

    def _parse_yara_object(self, misp_object: MISPObject | dict):
        indicator_args = {}
        custom_fields = defaultdict(list)
        for attribute in misp_object['Attribute']:
            relation = attribute['object_relation']
            value = attribute['value']
            feature = self._mapping.yara_object_mapping(relation)
            if feature is not None and feature not in indicator_args:
                if relation == 'yara':
                    indicator_args['pattern_type'] = attribute['type']
                indicator_args[feature] = value
            else:
                custom_fields[relation].append(value)
        if custom_fields:
            self._handle_observable_multiple_properties(
                indicator_args, custom_fields
            )
        self._handle_patterning_object_indicator(misp_object, indicator_args)

    ############################################################################
    #                        GALAXIES PARSING FUNCTIONS                        #
    ############################################################################

    def _create_acs_marking_definition(
            self, marking_id: str, marking_definition: dict,
            extension_definition: dict) -> MarkingDefinition:
        return MarkingDefinition(
            id=marking_id, interoperability=True, **marking_definition,
            extensions={
                _ACS_EXTENSION_ID: {
                    'extension_type': 'property-extension',
                    **extension_definition
                }
            }
        )

    def _create_country_galaxy_args(
            self, cluster: MISPGalaxyCluster | dict,
            galaxy: MISPGalaxy | dict, timestamp: datetime | None) -> dict:
        meta = cluster.get('meta', {})
        country_value = meta.get('ISO', cluster['value'])
        location_args = {
            'id': f"location--{cluster['uuid']}", 'type': 'location',
            'country': self._parse_country_value(country_value),
            'description': f"{galaxy['description']} | {cluster['value']}",
            'labels': self._create_galaxy_labels(galaxy, cluster),
            'name': cluster['description'], 'interoperability': True,
        }
        if meta.get('created') is not None:
            location_args['created'] = meta.pop('created')
            location_args['modified'] = meta.pop(
                'modified', location_args['created']
            )
            return location_args
        if meta.get('modified') is not None:
            modified = meta.pop('modified')
            location_args.update({'created': modified, 'modified': modified})
            return location_args
        if timestamp is None:
            if not cluster.get('timestamp'):
                return location_args
            timestamp = self._datetime_from_timestamp(cluster.pop('timestamp'))
        location_args.update({'created': timestamp, 'modified': timestamp})
        return location_args

    def _create_region_galaxy_args(
            self, cluster: MISPGalaxyCluster | dict,
            galaxy: MISPGalaxy | dict, timestamp: datetime | None) -> dict:
        meta = cluster.get('meta', {})
        region_value = cluster['value'].partition(' - ')[2] or cluster['value']
        location_args = {
            'id': f"location--{cluster['uuid']}", 'type': 'location',
            'description': (
                f"{galaxy['description']} | {cluster['description']}"
            ),
            'labels': self._create_galaxy_labels(galaxy, cluster),
            'name': region_value, 'interoperability': True,
            'region': (
                self._mapping.regions_mapping(region_value)
                or region_value.lower().replace(' ', '-')
            )
        }
        if meta.get('created') is not None:
            location_args['created'] = meta.pop('created')
            location_args['modified'] = meta.pop(
                'modified', location_args['created']
            )
            return location_args
        if meta.get('modified') is not None:
            modified = meta.pop('modified')
            location_args.update({'created': modified, 'modified': modified})
            return location_args
        if timestamp is None:
            if not cluster.get('timestamp'):
                return location_args
            timestamp = self._datetime_from_timestamp(cluster['timestamp'])
        location_args.update({'created': timestamp, 'modified': timestamp})
        return location_args

    def _parse_country_meta_field(self, meta_args: dict, country: list | str):
        if isinstance(country, list):
            country = country[0]
        meta_args['country'] = self._parse_country_value(country)

    def _parse_country_value(
            self, country_value: str, alpha_3: Optional[bool] = False) -> str:
        try:
            country = countries.lookup(country_value)
            if country is None:
                self._country_code_warning(country_value)
                return country_value
            return country.alpha_3 if alpha_3 else country.alpha_2
        except LookupError:
            self._country_code_warning(country_value)
            return country_value

    def _parse_location_attribute_galaxy(
            self, galaxy: MISPGalaxy | dict, location_args: dict):
        timestamp = location_args['modified']
        to_call = (
            self._parse_territorial_location_galaxy
            if galaxy['type'] in ('country', 'region')
            else self._parse_location_galaxy
        )
        self._handle_attribute_galaxy_relationships(
            location_args['id'], to_call(galaxy, timestamp), timestamp
        )

    def _parse_location_event_galaxy(self, galaxy: MISPGalaxy | dict):
        to_call = (
            self._parse_territorial_location_galaxy
            if galaxy['type'] in ('country', 'region')
            else self._parse_location_galaxy
        )
        self._handle_object_refs(to_call(galaxy, self.event_timestamp))

    def _parse_location_galaxy(self, galaxy: MISPGalaxy | dict,
                               timestamp: Optional[datetime] = None) -> list:
        object_refs = []
        for cluster in galaxy['GalaxyCluster']:
            if self._is_galaxy_parsed(object_refs, cluster):
                continue
            location_id = f"location--{cluster['uuid']}"
            location_args = self._create_galaxy_args(
                cluster, galaxy, location_id, timestamp
            )
            location = self._create_location(location_args)
            self._append_SDO_without_refs(location)
            object_refs.append(location_id)
            self.unique_ids[cluster['uuid']] = location_id
        return object_refs

    def _parse_location_parent_galaxy(self, galaxy: MISPGalaxy | dict):
        to_call = (
            self._parse_territorial_location_galaxy
            if galaxy['type'] in ('country', 'region')
            else self._parse_location_galaxy
        )
        self._handle_object_refs(to_call(galaxy))

    def _parse_territorial_location_galaxy(
            self, galaxy: MISPGalaxy | dict,
            timestamp: Optional[datetime] = None) -> list:
        to_call = f"_create_{galaxy['type']}_galaxy_args"
        object_refs = []
        for cluster in galaxy['GalaxyCluster']:
            if self._is_galaxy_parsed(object_refs, cluster):
                continue
            location_args = getattr(self, to_call)(cluster, galaxy, timestamp)
            if cluster.get('meta'):
                location_args.update(
                    self._parse_meta_custom_fields(
                        cluster['meta'], cluster['value']
                    )
                )
            location = self._create_location(location_args)
            self._append_SDO_without_refs(location)
            object_refs.append(location.id)
            self.unique_ids[cluster['uuid']] = location.id
        return object_refs

    ############################################################################
    #                  STIX OBJECTS CREATION HELPER FUNCTIONS                  #
    ############################################################################

    def _create_artifact(
            self, artifact_id: str, content: str,
            filename: Optional[str] = None,
            malware_sample: Optional[bool] = False) -> Artifact:
        args = {
            'id': artifact_id, 'payload_bin': content
        }
        if filename is not None:
            self._set_fixed_value(args, 'filename', filename)
        if malware_sample:
            args.update(
                self._mapping.malware_sample_additional_observable_values()
            )
        return Artifact(**args)

    @staticmethod
    def _create_attack_pattern(attack_pattern_args: dict) -> AttackPattern:
        return AttackPattern(**attack_pattern_args)

    def _create_bundle(self) -> Bundle:
        return Bundle(
            self.stix_objects, allow_custom=True,
            id=(
                f"bundle--{self._misp_event.get('uuid')}"
                if hasattr(self, "_misp_event") else None
            )
        )

    @staticmethod
    def _create_campaign(campaign_args: dict) -> Campaign:
        return Campaign(**campaign_args)

    @staticmethod
    def _create_course_of_action(course_of_action_args: dict) -> CourseOfAction:
        return CourseOfAction(**course_of_action_args)

    def _create_custom_attribute(self, custom_args: dict) -> MISPAttributeSDO:
        self._clean_custom_properties(custom_args)
        return MISPAttributeSDO(**custom_args)

    @staticmethod
    def _create_custom_galaxy(custom_args: dict) -> MISPGalaxyClusterSDO:
        # With no timestamp, created and modified take the export time
        return MISPGalaxyClusterSDO(**custom_args)

    def _create_custom_object(self, custom_args: dict) -> MISPObjectSDO:
        self._clean_custom_properties(custom_args)
        return MISPObjectSDO(**custom_args)

    @staticmethod
    def _create_email_address(
            address_id: str, email_address: str,
            display_name: Optional[str] = None) -> EmailAddress:
        args = {'id': address_id, 'value': email_address}
        if display_name is not None:
            args['display_name'] = display_name
        return EmailAddress(**args)

    @staticmethod
    def _create_file(file_id: str, filename: str) -> File:
        return File(id=file_id, name=filename)

    @staticmethod
    def _create_file_object(file_args: dict) -> File:
        return File(**file_args)

    @staticmethod
    def _create_identity(identity_args: dict) -> Identity:
        if any(field.startswith('x_') for field in identity_args):
            identity_args['allow_custom'] = True
        return Identity(**identity_args)

    def _create_identity_object(
            self, identity_id: str, orgname: str) -> Identity:
        identity_args = {
            'type': 'identity', 'id': identity_id, 'name': orgname,
            'created': self.event_timestamp, 'modified': self.event_timestamp,
            'identity_class': 'organization', 'interoperability': True
        }
        return self._create_identity(identity_args)

    @staticmethod
    def _create_indicator(indicator_args: dict) -> Indicator:
        indicator_args['spec_version'] = '2.1'
        if indicator_args.get('pattern_type') is None:
            indicator_args['pattern_type'] = 'stix'
        if indicator_args.get('pattern_version') is None:
            indicator_args['pattern_version'] = '2.1'
        return Indicator(**indicator_args)

    @staticmethod
    def _create_intrusion_set(intrusion_set_args: dict) -> IntrusionSet:
        return IntrusionSet(**intrusion_set_args)

    @staticmethod
    def _create_location(location_args: dict) -> Location:
        return Location(**location_args)

    @staticmethod
    def _create_malware_analysis(analysis_args: dict) -> MalwareAnalysis:
        return MalwareAnalysis(**analysis_args)

    @staticmethod
    def _create_malware(malware_args: dict) -> Malware:
        if 'is_family' not in malware_args:
            malware_args['is_family'] = False
        return Malware(**malware_args)

    @staticmethod
    def _create_note(note_args: dict) -> Note:
        if any(ref.startswith('x-misp-') for ref in note_args['object_refs']):
            note_args['allow_custom'] = True
        return Note(**note_args)

    def _create_observed_data(
            self, args: dict, observables: list) -> ObservedData:
        args['object_refs'] = [observable.id for observable in observables]
        observed_data = ObservedData(**args)
        getattr(self, self._results_handling_method)(observed_data)
        for observable in observables:
            getattr(self, self._results_handling_method)(observable)
        self._keep_misp_value_bodies(observables)
        return observed_data

    @staticmethod
    def _create_opinion(opinion_args: dict) -> Opinion:
        return Opinion(**opinion_args)

    @staticmethod
    def _create_PE_extension(extension_args: dict) -> WindowsPEBinaryExt:
        return WindowsPEBinaryExt(**extension_args)

    @staticmethod
    def _create_relationship(relationship_args: dict) -> Relationship:
        return Relationship(**relationship_args)

    @staticmethod
    def _create_report(report_args: dict) -> Report:
        return Report(**report_args)

    @staticmethod
    def _create_sighting(sighting_args: dict) -> Sighting:
        return Sighting(**sighting_args)

    @staticmethod
    def _create_threat_actor(threat_actor_args: dict) -> ThreatActor:
        return ThreatActor(**threat_actor_args)

    @staticmethod
    def _create_tool(tool_args: dict) -> Tool:
        return Tool(**tool_args)

    @staticmethod
    def _create_vulnerability(vulnerability_args: dict) -> Vulnerability:
        return Vulnerability(**vulnerability_args)

    @staticmethod
    def _create_windowsPESection(section_args: dict) -> WindowsPESection:
        return WindowsPESection(**section_args)

    ############################################################################
    #                   OBSERVABLE OBJECT PARSING FUNCTIONS.                   #
    ############################################################################

    def _parse_image_args(self, attributes: dict) -> Union[dict, None]:
        if attributes.get('attachment'):
            attachment = self._select_single_feature(attributes, 'attachment')
            artifact_args = self._parse_image_attachment(attachment)
            if artifact_args is not None:
                if attributes.get('url'):
                    value = self._select_single_feature(attributes, 'url')
                    self._set_fixed_value(artifact_args, 'url', value[0])
                return artifact_args
            attributes['attachment'] = attachment[0]
        if attributes.get('url'):
            url, uuid = self._select_single_feature(attributes, 'url')
            return {
                'id': self._parse_stix_object_id(
                    'attribute', 'artifact', {'uuid': uuid}
                ),
                'url': url
            }
        return None

    ############################################################################
    #                       PATTERNS CREATION FUNCTIONS.                       #
    ############################################################################

    @staticmethod
    def _create_credential_pattern(attributes: dict) -> list:
        pattern = []
        if attributes.get('username'):
            pattern.append(
                f"user-account:user_id = '{attributes.pop('username')}'"
            )
        if attributes.get('password'):
            for value in attributes.pop('password'):
                pattern.append(f"user-account:credential = '{value}'")
        return pattern

    @staticmethod
    def _create_process_image_pattern(image: str) -> str:
        return f"process:image_ref.name = '{image}'"

    ############################################################################
    #                      MISP VALUES WRITING FUNCTIONS                       #
    ############################################################################

    # STIX 2.1 writes the MISP values a standard object leaves over, its
    # galaxy meta and its fixed MISP fields in the MISP property extension,
    # and those of its nested parts in their Nested Rooms there. The MISP
    # records no STIX object maps go as the `misp-*` types of their MISP
    # Extensions

    def _allow_custom_references(self, args: dict, reference_ids: tuple):
        # The `misp-*` types are registered, and none is a custom one
        pass

    def _attach_nested_rooms(self, args: dict, name: str, rooms: dict | list):
        # A list room is keyed by the position of the STIX item, in decimal,
        # and holds only the items with values. A list room with no item is
        # left out, and so is a PE room left with nothing
        if isinstance(rooms, dict):
            # The PE room: the rooms of its sections are its one list room,
            # the rest the values of the PE
            rooms = dict(rooms)
            sections = self._keyed_room(rooms.pop('sections', []))
            if sections:
                rooms['sections'] = sections
        else:
            rooms = self._keyed_room(rooms)
        if rooms:
            self._property_extension_body(args)[name] = rooms

    def _create_custom_attribute_args(
            self, attribute: MISPAttribute | dict) -> dict:
        # The id carries the uuid, and `type` is the STIX one
        custom_args = {
            'attribute_type': attribute['type'], 'value': attribute['value'],
            'category': attribute['category'], 'to_ids': self._to_ids(attribute)
        }
        if attribute.get('comment'):
            custom_args['comment'] = attribute['comment']
        for field in _misp_time_fields:
            if attribute.get(field):
                custom_args[field] = self._datetime_from_str(attribute[field])
        if attribute.get('data'):
            # Its payload, that of a malware sample falling back here too
            data = attribute['data']
            if not isinstance(data, str):
                data = b64encode(data.getvalue()).decode()
            custom_args['data'] = data
        return custom_args

    def _create_custom_galaxy_args(
            self, cluster: MISPGalaxyCluster | dict, galaxy_name: str,
            description: str) -> dict:
        # The cluster's description and its galaxy's each keep their own
        # property
        custom_args = {
            'galaxy_name': galaxy_name, 'galaxy_type': cluster['type'],
            'value': cluster['value']
        }
        if description:
            custom_args['galaxy_description'] = description
        if cluster.get('description'):
            custom_args['description'] = cluster['description']
        if cluster.get('meta'):
            meta = {}
            for key, values in cluster['meta'].items():
                if values is None or values == []:
                    # A key with no value has nothing to carry, nor any
                    # spelling
                    continue
                field = self._sanitise_meta_field(key)
                meta[field] = (
                    values[0] if isinstance(values, list) and len(values) == 1
                    else values
                )
                # The channel spells the keys of the `meta` dictionary back
                self._record_original_name(
                    custom_args, field, key, prefix='',
                    channel='original_names'
                )
            if meta:
                custom_args['meta'] = meta
        return custom_args

    def _create_custom_object_args(
            self, misp_object: MISPObject | dict) -> dict:
        custom_args = {
            'name': misp_object['name'],
            'meta_category': misp_object['meta-category'],
            'attributes': [
                self._parse_custom_object_attribute(attribute)
                for attribute in misp_object['Attribute']
            ]
        }
        if misp_object.get('comment'):
            custom_args['comment'] = misp_object['comment']
        for field in _misp_time_fields:
            if misp_object.get(field):
                custom_args[field] = self._datetime_from_str(misp_object[field])
        return custom_args

    @staticmethod
    def _custom_object_type(kind: str) -> str:
        return f'misp-{kind}'

    @staticmethod
    def _extension_property_value(value: Any) -> Any:
        # The body holds its values as the bundle carries them: a datetime
        # pymisp parsed goes as the timestamp stix2 serialises it to
        if isinstance(value, list):
            return [
                MISPtoSTIX21Parser._extension_property_value(item)
                for item in value
            ]
        if isinstance(value, datetime):
            return format_datetime(value)
        return value

    @staticmethod
    def _is_misp_value_property(name: str, value: Any) -> bool:
        # The leftovers of an object all sit in the MISP property extension
        return name == 'extensions' and list(value) == [
            _MISP_PROPERTY_EXTENSION_ID
        ]

    def _keep_misp_value_bodies(self, observables: list):
        # A MISP object's pattern is built after its Observed Data, and reads
        # the values its observables hold: an observable another one
        # references holds the values the pattern reaches through that
        # reference
        referenced = {
            observable[step]: (observable.type, step)
            for observable in observables
            for step in ('parent_ref', 'content_ref') if step in observable
        }
        self._misp_value_bodies = {
            referenced.get(observable.id, (observable.type, None)):
                observable['extensions'][_MISP_PROPERTY_EXTENSION_ID]
            for observable in observables
            if _MISP_PROPERTY_EXTENSION_ID in observable.get('extensions', {})
        }

    @staticmethod
    def _keyed_room(rooms: list) -> dict:
        # The rooms of a STIX list's items, by position, in ascending order
        return {str(index): room for index, room in enumerate(rooms) if room}

    @staticmethod
    def _misp_extension_ids(stix_object: _STIX_OBJECT_TYPING) -> list:
        # A `misp-*` object names the MISP Extension of its type as a key of
        # its extensions, and a standard object the property extension; an
        # Indicator also names the property extension in the paths its
        # pattern compares, as `_misp_value_pattern_path` writes them
        extension_ids = [
            identifier for identifier in stix_object.get('extensions', {})
            if identifier in _MISP_EXTENSION_IDS
        ]
        if (stix_object['type'] == 'indicator'
                and stix_object.get('pattern_type') == 'stix'
                and _MISP_PROPERTY_EXTENSION_ID not in extension_ids
                and _PROPERTY_EXTENSION_PATH in stix_object['pattern']):
            extension_ids.append(_MISP_PROPERTY_EXTENSION_ID)
        return extension_ids

    def _misp_value_in_list(
            self, location: _PatternLocation, name: str) -> bool:
        room = self._misp_value_bodies.get(
            (location.stix_type, location.reference_step), {}
        )
        try:
            for key in self._room_keys(location.room_path):
                room = room[key]
        except KeyError:
            return False
        return isinstance(room.get(name), list)

    def _misp_value_pattern_path(
            self, location: _PatternLocation, name: str) -> str:
        # The MISP values sit in the property extension of the observable,
        # or of the one the reference step reaches, a nested part's in its
        # Nested Room behind the id
        segments = [location.reference_step] if location.reference_step else []
        segments.extend(('extensions', _MISP_PROPERTY_EXTENSION_ID))
        name = _extension_property_name(name)
        path = (
            '.'.join(self._quote_segment(segment) for segment in segments)
            + self._render_room_path(self._room_keys(location.room_path))
            + f'.{self._quote_segment(name)}'
        )
        if self._misp_value_in_list(location, name):
            # A comparison on a list holds through `[*]` only: a bare path to
            # a list is false (§9.6.1)
            path += '[*]'
        return f'{location.stix_type}:{path}'

    def _parse_custom_object_attribute(
            self, attribute: MISPAttribute | dict) -> dict:
        # An item keeps MISP's own keys: a dictionary in a list, its `type`
        # clashes with nothing
        custom_attribute = {
            key: attribute[key] for key in _object_attributes_fields
        }
        if '(s)' in custom_attribute['object_relation']:
            object_relation = custom_attribute.pop('object_relation')
            custom_attribute['object_relation'] = object_relation.replace(
                '(s)', ''
            )
        for field in _object_attributes_additional_fields:
            if attribute.get(field):
                custom_attribute[field] = attribute[field]
        custom_attribute['to_ids'] = self._to_ids(attribute)
        if attribute.get('data'):
            data = attribute['data']
            if not isinstance(data, str):
                data = b64encode(data.getvalue()).decode()
            custom_attribute['data'] = data
        for field in _misp_time_fields:
            if attribute.get(field):
                # Nothing types an item's values: they go as STIX timestamps
                custom_attribute[field] = format_datetime(
                    self._datetime_from_str(attribute[field])
                )
        return custom_attribute

    @staticmethod
    def _property_extension_body(args: dict) -> dict:
        # The body comes with the first value: an object with nothing to
        # carry gets none
        return args.setdefault('extensions', {}).setdefault(
            _MISP_PROPERTY_EXTENSION_ID,
            {'extension_type': 'property-extension'}
        )

    @staticmethod
    def _room_keys(room_path: tuple) -> tuple:
        # A position in a STIX list reaches its item's room by the room key,
        # which a pattern quotes, since it starts with a digit
        return tuple(str(step) for step in room_path)

    def _set_fixed_value(self, args: dict, name: str, value: Any):
        # A fixed MISP field keeps its own name, with no fold and no escape
        body = self._property_extension_body(args)
        if name in body:
            # Another relation of the object folds to the same name: the
            # field's value wins, and the value it replaces is reported lost
            self._extension_property_collision_warning(
                self._current_misp_object, name, name
            )
        body[name] = value

    def _set_leftovers(
            self, args: dict, leftovers: dict, room: Optional[dict] = None):
        # A part nested in a STIX object is left as STIX has it: its values
        # go in its room, which the object's builder attaches
        for relation, value in leftovers.items():
            body = (
                self._property_extension_body(args) if room is None else room
            )
            name = _extension_property_name(relation)
            if name in body:
                # Two values on one name, from relations folding or escaped
                # to it or from one relation written twice: the last value
                # wins, and the value it replaces is reported lost
                self._extension_property_collision_warning(
                    self._current_misp_object, relation, name
                )
            body[name] = self._extension_property_value(value)

    def _set_meta_seen_value(
            self, meta_args: dict, object_type: str, key: str, values: Any,
            cluster_value: str):
        if object_type in self._mapping.types_without_seen_properties():
            # A MISP value like any other meta the type has no property for
            self._set_meta_value(meta_args, key, values, cluster_value)
            return
        meta_args[key] = self._parse_datetime_meta_field(values)

    def _set_meta_value(
            self, meta_args: dict, key: str, values: Any, cluster_value: str):
        if values is None or values == []:
            # A key with no value has nothing to carry, nor any spelling
            return
        body = self._property_extension_body(meta_args)
        # The escape keeps a key off the names the body uses for itself, the
        # channel's included, so every key keeps its value
        name = _extension_property_name(key)
        if name in body:
            self._galaxy_meta_extension_collision_warning(
                cluster_value, key, name
            )
        if isinstance(values, list) and len(values) == 1:
            values = values[0]
        body[name] = values
        self._record_original_name(
            body, name, key, prefix='', channel='original_names'
        )

    @staticmethod
    def _set_sighting_source(sighting_args: dict, source: str):
        sighting_args['description'] = source

    def _to_ids(self, attribute: MISPAttribute | dict) -> bool:
        # Written whether true or false: an attribute that does not say takes
        # the default of its type
        return bool(
            attribute.get(
                'to_ids', self._mapping.to_ids_default_value(attribute['type'])
            )
        )

    ############################################################################
    #                            UTILITY FUNCTIONS.                            #
    ############################################################################

    @staticmethod
    def _annotates(references: list) -> bool:
        for reference in references:
            if reference['relationship_type'] == 'annotates':
                return True
        return False

    @staticmethod
    def _get_address_type(address: str) -> Union[IPv4Address, IPv6Address]:
        if ':' in address:
            return IPv6Address
        return IPv4Address

    def _handle_empty_note_refs(self) -> list:
        object_type = 'report' if self._is_published() else 'grouping'
        return [f"{object_type}--{self._misp_event['uuid']}"]

    def _parse_image_attachment(self, attachment: tuple) -> Union[dict, None]:
        if len(attachment) < 3:
            return None
        filename, data, uuid = attachment
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        artifact_args = {
            'payload_bin': data,
            'id': self._parse_stix_object_id(
                'attribute', 'artifact', {'uuid': uuid}
            )
        }
        if '.' in filename:
            artifact_args['mime_type'] = f"image/{filename.split('.')[-1]}"
        self._set_fixed_value(artifact_args, 'filename', filename)
        return artifact_args

    def _parse_opinion_level(self, opinion: int) -> str:
        if opinion > 80:
            return 'strongly-agree'
        if opinion > 60:
            return 'agree'
        if opinion > 40:
            return 'neutral'
        if opinion > 20:
            return 'disagree'
        return 'strongly-disagree'
