#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
import re
from .exceptions import (
    InvalidHashValueError, InvalidMISPInputError, _UnbuildableRecordError)
from .exportparser import MISPtoSTIXParser
from ..tools.misp_object_templates import (
    _custom_property_name, _fold_relation, _CUSTOM_PROPERTY_PREFIX,
    _MISP_PROJECT_IDENTITY_ID, _ORIGINAL_NAMES_PROPERTY)
from abc import ABCMeta, abstractmethod
from base64 import b64encode
from collections import defaultdict
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime
from dateutil import parser
from functools import lru_cache
from io import BytesIO
from pathlib import Path
from pymisp import (
    MISPAttribute, MISPEvent, MISPEventReport, MISPGalaxy, MISPGalaxyCluster,
    MISPNote, MISPObject, MISPOpinion)
from pymisp.exceptions import PyMISPError
from pymisp.tools import (
    validate_attribute, validate_attributes, validate_event, validate_objects)
from stix2.hashes import check_hash, Hash
from stix2.parsing import parse as stix2_parse
from stix2.properties import ListProperty, StringProperty
from stix2.v20.bundle import Bundle as Bundle_v20
from stix2.v21.bundle import Bundle as Bundle_v21
from stix2.v20.sdo import (
    AttackPattern as AttackPattern_v20, Campaign as Campaign_v20,
    CourseOfAction as CourseOfAction_v20, CustomObject as CustomObject_v20,
    Identity as Identity_v20, Indicator as Indicator_v20,
    IntrusionSet as IntrusionSet_v20, Malware as Malware_v20,
    ObservedData as ObservedData_v20, Tool as Tool_v20,
    Vulnerability as Vulnerability_v20)
from stix2.v21.sdo import (
    AttackPattern as AttackPattern_v21, Campaign as Campaign_v21,
    CourseOfAction as CourseOfAction_v21, CustomObject as CustomObject_v21,
    Identity as Identity_v21, Indicator as Indicator_v21,
    IntrusionSet as IntrusionSet_v21, Location, Malware as Malware_v21, Note,
    ObservedData as ObservedData_v21, Tool as Tool_v21,
    Vulnerability as Vulnerability_v21)
from typing import Any, Callable, Iterator, NamedTuple, Optional, Union

try:
    from datetime import UTC
except ImportError:
    from datetime import timezone
    UTC = timezone.utc

_event_report_regex = r'@[!]?\[%s\]\([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\)'
_label_fields = ('type', 'category')
_labelled_object_types = ('malware', 'threat-actor', 'tool')
_misp_time_fields = ('first_seen', 'last_seen')
_observed_data_time_fields = ('first_observed', 'last_observed')
_sdo_time_fields = ('created', 'modified')
# STIX 2.0 / 2.1 §2.3: dictionary keys also allow A-Z and `-`
_DICTIONARY_KEY_FORBIDDEN_RE = re.compile(r'[^A-Za-z0-9_-]')
_KEYWORD_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')

_MISP_DATA_LAYER = Union[
    dict, MISPAttribute, MISPEventReport, MISPObject
]

_INDICATOR_TYPING = Union[Indicator_v20, Indicator_v21]
_OBSERVED_DATA_TYPING = Union[ObservedData_v20, ObservedData_v21]
_STIX_OBJECT_TYPING = Union[
    AttackPattern_v20, AttackPattern_v21, Campaign_v20, Campaign_v21,
    CourseOfAction_v20, CourseOfAction_v21, CustomObject_v20, CustomObject_v21,
    Identity_v20, Identity_v21, Indicator_v20, Indicator_v21,
    IntrusionSet_v20, IntrusionSet_v21, Location, Malware_v20, Malware_v21,
    Note, ObservedData_v20, ObservedData_v21, Tool_v20, Tool_v21,
    Vulnerability_v20, Vulnerability_v21, dict
]


class _PatternLocation(NamedTuple):
    """Where a MISP value sits on the observable an Indicator pattern
    compares, which each version turns into the object path of the
    comparison."""
    # The STIX type of the observable
    stix_type: str
    # The reference the comparison steps through: `parent_ref` or
    # `content_ref`
    reference_step: Optional[str] = None
    # The Nested Room holding the value, as the keys and the positions in a
    # STIX list that reach it: `('windows_pebinary_ext',)`,
    # `('windows_pebinary_ext', 'sections', n)` or `('values', n)`. 2.0
    # renders a position as the list index, 2.1 as the room key
    room_path: tuple = ()


_MISP_EXTENSIONS_PATH = (
    Path(__file__).resolve().parent.parent / 'data' / 'misp_extensions'
)


@lru_cache(maxsize=None)
def _packaged_misp_extension_object(identifier: str):
    # A MISP Extension definition, or the MISP Project identity authoring
    # them, as the package holds it, loaded on its first use only
    with open(_MISP_EXTENSIONS_PATH / f'{identifier}.json', 'rt',
              encoding='utf-8') as f:
        return stix2_parse(f.read(), version='2.1')


class MISPtoSTIX2Parser(MISPtoSTIXParser, metaclass=ABCMeta):
    def __init__(self, use_cti_uuids: bool):
        super().__init__()
        self.__ids: dict = {}
        self.__index = 0
        self.__initiated = False
        self.__use_cti_uuids = use_cti_uuids
        # Whether the bundle is assembled from events, each with its Report,
        # or from a collection, which has none: an event's galaxies go
        # through the collections' appending method too
        self.__assembling_event = False
        self._id_parsing_function = {
            'attribute': '_define_stix_object_id',
            'object': '_define_stix_object_id'
        }
        self._markings = {}
        # The MISP object being converted, which the messages about the MISP
        # values of its STIX objects name
        self._current_misp_object: Optional[MISPObject | dict] = None

    def parse_misp_attribute(self, attribute: MISPAttribute | dict):
        self._results_handling_method = '_append_SDO_without_refs'
        self.__assembling_event = False
        self._set_identifier('attribute feed')
        if not self.__initiated:
            self._initiate_feed_parsing()
        self.__relationships = []
        self._bind_shared_args(
            self._handle_identity_from_feed(attribute.get('Event', {}))
        )
        try:
            misp_attribute = validate_attribute(attribute)
        except PyMISPError as exception:
            self._validation_errors(
                self._record_load_error(str(exception), attribute)
            )
            return
        self._resolve_attribute(misp_attribute)
        if self.relationships:
            self._handle_relationships()

    def parse_misp_attributes(self, attributes: list):
        self._results_handling_method = '_append_SDO_without_refs'
        self.__assembling_event = False
        self._set_identifier('attributes collection')
        if not self.__initiated:
            self._initiate_attributes_parsing()
        else:
            self.__relationships = []
        event = (
            attributes.get('Event', {}) if isinstance(attributes, dict) else {}
        )
        if 'Attribute' in attributes:
            if 'Galaxy' in attributes:
                self._parse_event_galaxies(attributes['Galaxy'])
            attributes = attributes['Attribute']
        for attribute in attributes:
            if attribute.get('Attribute') is not None:
                attribute = attribute['Attribute']
            self._bind_shared_args(
                self._handle_identity_from_feed(attribute.get('Event', event))
            )
            try:
                attribute = validate_attribute(attribute)
            except PyMISPError as exception:
                self._validation_errors(
                    self._record_load_error(str(exception), attribute)
                )
                continue
            self._resolve_attribute(attribute)
        if self._markings:
            for marking in self._markings.values():
                if not marking['used']:
                    self._append_SDO_without_refs(marking['marking'])
                    marking['used'] = True
        if self.relationships:
            self._handle_relationships()

    def parse_misp_event(self, misp_event: MISPEvent | dict):
        self._results_handling_method = '_append_SDO'
        self.__assembling_event = True
        if not self.__initiated:
            self._initiate_events_parsing()
        self._parse_misp_event(misp_event)

    def parse_misp_object(self, misp_object: MISPObject | dict):
        self._results_handling_method = '_append_SDO_without_refs'
        self.__assembling_event = False
        self._set_identifier('objects collection')
        if not self.__initiated:
            self._initiate_objects_parsing()
        else:
            self.__relationships = []
        event = misp_object.get('Event', {})
        if 'Object' in misp_object:
            misp_object = misp_object['Object']
        errors = defaultdict(list)
        if isinstance(misp_object, list):
            objects = [
                self._sanitise_object_template_name(obj) for obj in misp_object
            ]
            valid_objects = self._validate_records(
                validate_objects, objects, errors
            )
            for obj in valid_objects:
                self._bind_shared_args(
                    self._handle_identity_from_feed(obj.get('Event', event))
                )
                self._resolve_object(obj)
        else:
            self._bind_shared_args(self._handle_identity_from_feed(event))
            self._resolve_valid_object(misp_object, errors)
        if errors:
            self._handle_validation_errors(errors)
        if self._objects_to_parse:
            self._resolve_objects_to_parse()
        if self.relationships:
            self._handle_relationships()

    def parse_misp_objects(self, misp_objects: list):
        self._results_handling_method = '_append_SDO_without_refs'
        self.__assembling_event = False
        self._set_identifier('objects collection')
        if not self.__initiated:
            self._initiate_objects_parsing()
        else:
            self.__relationships = []
        errors = defaultdict(list)
        for misp_object in misp_objects:
            if 'Object' in misp_object:
                misp_object = misp_object['Object']
            self._bind_shared_args(
                self._handle_identity_from_feed(misp_object.get('Event', {}))
            )
            self._resolve_valid_object(misp_object, errors)
        if errors:
            self._handle_validation_errors(errors)
        if self._objects_to_parse:
            self._resolve_objects_to_parse()
        if self.relationships:
            self._handle_relationships()

    def _resolve_valid_object(
            self, misp_object: MISPObject | dict, errors: dict):
        # An object pymisp cannot load is skipped, its error recorded.
        valid_objects = self._validate_records(
            validate_objects,
            [self._sanitise_object_template_name(misp_object)], errors
        )
        for valid_object in valid_objects:
            self._resolve_object(valid_object)

    def _parse_json_content(self, json_content: dict | list):
        self._results_handling_method = '_append_SDO'
        if not isinstance(json_content, (dict, list)):
            raise InvalidMISPInputError('Input does not look like MISP data.')
        if isinstance(json_content, dict) and 'response' in json_content:
            # restSearch output: stay lenient - a list that is not all objects
            # is treated as events, so malformed items surface as per-item
            # conversion errors rather than an Invalid Input error.
            json_content = json_content['response']
            if isinstance(json_content, list):
                if all('Object' in content for content in json_content):
                    self.parse_misp_objects(json_content)
                else:
                    self._parse_misp_events(json_content)
            else:
                self.parse_misp_attributes(json_content)
        elif isinstance(json_content, list):
            self._dispatch_misp_list(json_content)
        else:
            self._dispatch_misp_dict(json_content)

    def _dispatch_misp_list(self, json_content: list):
        # Events first: a bare event also carries 'Attribute'/'Object' keys.
        if all('Event' in content or 'info' in content
               for content in json_content):
            self._parse_misp_events(json_content)
        elif all('Object' in content for content in json_content):
            self.parse_misp_objects(json_content)
        elif all('Attribute' in content or 'type' in content
                 for content in json_content):
            self.parse_misp_attributes(json_content)
        else:
            raise InvalidMISPInputError('Input does not look like MISP data.')

    def _dispatch_misp_dict(self, json_content: dict):
        # 'Event'/'info' first: a bare event also carries 'Attribute'/'Object'.
        if 'Event' in json_content or 'info' in json_content:
            self.parse_misp_event(json_content)
        elif 'Attribute' in json_content:
            if isinstance(json_content['Attribute'], list):
                self.parse_misp_attributes(json_content)
            else:
                self.parse_misp_attribute(json_content)
        elif 'Object' in json_content:
            self.parse_misp_object(json_content)
        elif 'type' in json_content:
            self.parse_misp_attribute(json_content)
        else:
            raise InvalidMISPInputError('Input does not look like MISP data.')

    def _parse_misp_events(self, events: list):
        self.__assembling_event = True
        if not self.__initiated:
            self._initiate_events_parsing()
        for event in events:
            self._parse_misp_event(event)
            self.__index = len(self.stix_objects)

    def _parse_misp_event(self, misp_event: MISPEvent | dict):
        errors = defaultdict(list)
        if isinstance(misp_event, dict):
            loaded_event = self._load_misp_event(misp_event, errors)
            # The event before it, if any, still names the bundle.
            if loaded_event is None:
                return
            self._misp_event = loaded_event
        else:
            self._misp_event = validate_event(misp_event, errors)
        # An event with no uuid of its own only has one once pymisp loaded it.
        self._set_identifier(self._misp_event['uuid'])
        if errors:
            self._handle_validation_errors(errors)
        self.__event_timestamp = self._handle_event_timestamp()
        self.__object_refs = []
        self.__relationships = []
        self._bind_shared_args(self._handle_identity_from_event())
        if self._misp_event.get('EventReport'):
            self._id_parsing_function = {
                'attribute': '_define_stix_object_id_from_attribute',
                'object': '_define_stix_object_id_from_object'
            }
            self._event_report_matching = defaultdict(list)
            self._handle_attributes_and_objects()
            for event_report in self._misp_event['EventReport']:
                note = self._parse_event_report(event_report)
                self._append_SDO(note)
                self._handle_analyst_data(note, data_layer=event_report)
        else:
            self._id_parsing_function = {
                'attribute': '_define_stix_object_id',
                'object': '_define_stix_object_id'
            }
            self._handle_attributes_and_objects()
        report = self._generate_report_from_event()
        self.stix_objects.insert(self.__index, report)

    def _load_misp_event(
            self, misp_event: dict, errors: dict) -> Optional[MISPEvent]:
        """Load an event, losing only the records pymisp cannot load.

        pymisp loads the whole event before it skips any record, so a single
        unloadable record would cost the event. On a load failure the event is
        loaded again without its attributes and objects, which are then loaded
        one by one: the event itself is skipped only when its own fields cannot
        be loaded.

        pymisp also pops keys from the dictionaries it loads: every load works
        on a copy, so the caller's input is left untouched.

        :param misp_event: MISP event, in its dictionary form
        :param errors: dictionary populated with the validation messages
        :return: the loaded event, or None when it cannot be loaded at all
        """
        event = misp_event.get('Event', misp_event)
        self._set_identifier(event.get('uuid') or 'misp event')
        misp_event = self._sanitise_event_object_names(misp_event)
        try:
            return validate_event(deepcopy(misp_event), errors)
        except PyMISPError:
            pass
        event = deepcopy(misp_event.get('Event', misp_event))
        attributes = event.pop('Attribute', None) or []
        objects = event.pop('Object', None) or []
        try:
            loaded_event = validate_event(event, errors)
        except PyMISPError as exception:
            self._validation_errors(str(exception))
            return None
        loaded_event.attributes = list(
            self._validate_records(validate_attributes, attributes, errors)
        )
        for misp_object in self._validate_records(
                validate_objects, objects, errors):
            loaded_event.add_object(misp_object)
        return loaded_event

    def _validate_records(
            self, validate: Callable, records: list,
            errors: dict) -> Iterator[MISPAttribute | MISPObject]:
        """Validate records one at a time, for the Error of a record pymisp
        cannot load to name the record.

        :param validate: pymisp's `validate_attributes` or `validate_objects`
        :param records: the attributes or the objects to load
        :param errors: dictionary populated with the validation messages
        :return: the records pymisp loads
        """
        for record in records:
            record_errors = defaultdict(list)
            yield from validate([record], record_errors)
            for message_type, messages in record_errors.items():
                if message_type == 'errors':
                    messages = [
                        self._record_load_error(message, record)
                        for message in messages
                    ]
                errors[message_type].extend(messages)

    @staticmethod
    def _record_load_error(message: str, record: dict) -> str:
        # pymisp says what fails to load, not which record: the uuid goes
        # where pymisp's own validation messages put it
        uuid = record.get('uuid') if isinstance(record, dict) else None
        if not isinstance(uuid, str) or not uuid or uuid in message:
            return message
        label, separator, cause = message.partition(': ')
        return f'{label} <{uuid}>{separator}{cause}'

    def _define_stix_object_id(
            self, feature: str, misp_object: MISPObject | dict) -> str:
        return f"{feature}--{misp_object['uuid']}"

    def _define_stix_object_id_from_attribute(
            self, feature: str, attribute: MISPAttribute | dict) -> str:
        attribute_uuid = attribute['uuid']
        stix_id = f'{feature}--{attribute_uuid}'
        self._event_report_matching[attribute_uuid].append(stix_id)
        return stix_id

    def _define_stix_object_id_from_object(
            self, feature: str, misp_object: MISPObject | dict) -> str:
        object_uuid = misp_object['uuid']
        stix_id = f'{feature}--{object_uuid}'
        self._event_report_matching[object_uuid].append(stix_id)
        for attribute in misp_object['Attribute']:
            self._event_report_matching[attribute['uuid']].append(stix_id)
        return stix_id

    def _handle_attributes_and_objects(self):
        if self._misp_event.get('Attribute'):
            for attribute in self._misp_event['Attribute']:
                self._resolve_attribute(attribute)
        if self._misp_event.get('Object'):
            self._objects_to_parse = defaultdict(dict)
            self._resolve_objects()
            if self._objects_to_parse:
                self._resolve_objects_to_parse()

    def _bind_shared_args(self, identity_id: str | None):
        shared_args = {'interoperability': True}
        if identity_id is not None:
            shared_args['created_by_ref'] = identity_id
        self.__shared_args = shared_args

    def _handle_event_timestamp(self) -> datetime:
        event_timestamp = self._misp_event.get('timestamp')
        if event_timestamp is not None:
            return self._datetime_from_timestamp(event_timestamp)
        return datetime.now(UTC)

    def _handle_identity_from_event(self) -> str | None:
        orgc = self._misp_event.get('Orgc', {})
        if any(orgc.get(feature) is None for feature in ('name', 'uuid')):
            if not orgc:
                self._missing_orgc_error()
            else:
                self._missing_orgc_field_error(orgc)
            return None
        identity_id = f"identity--{orgc['uuid']}"
        if identity_id not in self.unique_ids:
            self.unique_ids[identity_id] = identity_id
            identity = self._create_identity_object(identity_id, orgc['name'])
            self._append_SDO_without_refs(identity)
            self.__index += 1
        return identity_id

    def _handle_identity_from_feed(self, event: dict) -> str | None:
        if 'Orgc' in event:
            identity_id = f"identity--{event['Orgc']['uuid']}"
            if identity_id not in self.unique_ids:
                identity_args = {
                    'type': 'identity', 'identity_class': 'organization',
                    'id': identity_id, 'name': event['Orgc']['name']
                }
                identity = self._create_identity(identity_args)
                self._append_SDO_without_refs(identity)
                self.unique_ids[identity_id] = identity_id
            return identity_id

    def _initiate_attributes_parsing(self):
        self.__objects = []
        self.__object_refs = []
        self.__relationships = []
        self.__initiated = True

    def _initiate_events_parsing(self):
        self.__objects = []
        self.__index = 0
        self.__initiated = True

    def _initiate_feed_parsing(self):
        self.__objects = []
        self.__relationships = []
        self.__initiated = True

    def _initiate_objects_parsing(self):
        self._objects_to_parse = defaultdict(dict)
        self.__objects = []
        self.__object_refs = []
        self.__relationships = []
        self.__initiated = True

    @property
    def bundle(self) -> Union[Bundle_v20, Bundle_v21]:
        """
        Returns a STIX Bundle with the STIX objects converted from MISP.
        Every variable used so far to store objects, IDs, references and so on must
        be then re-initialised so the next MISP content that is converted does not
        concern the Bundle that is generated here.
        """
        self.__ids = {}
        self.__initiated = False
        self._markings = {}
        self.__index = 0
        return self._create_bundle()

    @property
    def event_timestamp(self) -> datetime:
        try:
            return self.__event_timestamp
        except AttributeError:
            event_timestamp = datetime.now(UTC)
            self.__event_timestamp = event_timestamp
            return event_timestamp

    @property
    def fetch_stix_objects(self) -> list:
        """
        Fetch the list of STIX objects to be handled outside of this class (like to
        add them in a STIX Bundle).
        Variables like the ones containind STIX objects, references and so on are
        re-initialised, but the list of unique IDs for instance remains the same.
        """
        self.__initiated = False
        return self.__objects

    @property
    def use_cti_uuids(self) -> bool:
        return self.__use_cti_uuids

    @property
    def object_refs(self) -> list:
        return self.__object_refs

    @property
    def relationships(self) -> list:
        return self.__relationships

    @property
    def shared_args(self) -> dict:
        return self.__shared_args

    @property
    def stix_objects(self) -> list:
        """
        Simply returns the list of STIX objects.
        All variables containing the IDs, STIX objects, references and so on
        remain the same and are not re-initialised.
        """
        return self.__objects

    @property
    def unique_ids(self) -> dict:
        return self.__ids

    ############################################################################
    #                          MAIN PARSING FUNCTIONS                          #
    ############################################################################

    def _add_misp_extension_object(self, identifier: str):
        misp_extension_object = _packaged_misp_extension_object(identifier)
        self.unique_ids[identifier] = identifier
        if self.__assembling_event:
            # With the organisation identity, ahead of the event's Report
            self.stix_objects.insert(self.__index, misp_extension_object)
            self.__index += 1
            return
        # A collection has no Report: directly ahead of the object using it
        self.stix_objects.append(misp_extension_object)

    def _add_misp_extensions(self, stix_object: _STIX_OBJECT_TYPING):
        # The bundle carries each MISP Extension an object entering it uses,
        # once, and the MISP Project identity authoring them ahead of the
        # first one. Only what enters the bundle counts: an object refused
        # and replaced by the custom record uses nothing
        for extension_id in self._misp_extension_ids(stix_object):
            if extension_id in self.unique_ids:
                continue
            if _MISP_PROJECT_IDENTITY_ID not in self.unique_ids:
                # An organisation with the MISP Project's uuid keeps its own
                # identity: the first one written wins
                self._add_misp_extension_object(_MISP_PROJECT_IDENTITY_ID)
            self._add_misp_extension_object(extension_id)

    def _append_SDO(self, stix_object):
        self._add_misp_extensions(stix_object)
        self.stix_objects.append(stix_object)
        self.object_refs.append(stix_object.id)

    def _append_SDO_without_refs(self, stix_object):
        self._add_misp_extensions(stix_object)
        self.stix_objects.append(stix_object)

    def _generate_report_from_event(self):
        report_args = {
            'created': self.event_timestamp, 'modified': self.event_timestamp,
            'labels': ['Threat-Report','misp:tool="MISP-STIX-Converter"'],
            **self.shared_args, 'name': self._misp_event.get(
                'info',
                f'MISP Event exported to STIX {self._version} with misp-stix.'
            )
        }
        markings = self._handle_event_tags_and_galaxies()
        if markings:
            self._handle_markings(report_args, markings)
        if self.relationships:
            self._handle_relationships()
        if self._markings:
            for marking in self._markings.values():
                if not marking['used']:
                    self._append_SDO_without_refs(marking['marking'])
                    marking['used'] = True
        if self._is_published():
            report_id = f"report--{self._misp_event['uuid']}"
            if not self.object_refs:
                self._handle_empty_object_refs(report_id, self.event_timestamp)
            published = self._datetime_from_timestamp(
                self._misp_event['publish_timestamp']
            )
            report_args.update(
                {
                    'id': report_id, 'type': 'report',
                    'published': published, 'allow_custom': True
                }
            )
            self._handle_analyst_data(report_args)
            report_args['object_refs'] = self.object_refs
            report = self._create_report(report_args)
            return report
        return self._handle_unpublished_report(report_args)

    def _load_cti_uuid_catalog(self):
        current_path = Path(os.path.dirname(os.path.realpath(__file__)))
        catalog_path = current_path.parent / 'data' / 'cti_uuid_catalog.json'
        with open(catalog_path, 'rt', encoding='utf-8') as f:
            self._cti_uuid_catalog = json.loads(f.read())

    def _lookup_cti_uuid(
            self, catalog: dict, value: str,
            meta: dict | None, object_type: str) -> str | None:
        by_name = catalog['by_name']
        by_ext_id = catalog['by_ext_id']
        if object_type in by_name.get(value, {}):
            return by_name[value][object_type]
        if ' - ' in value:
            for part in value.split(' - '):
                if object_type in by_name.get(part, {}):
                    return by_name[part][object_type]
        if meta:
            for ext_id in meta.get('external_id', []):
                if object_type in by_ext_id.get(ext_id, {}):
                    return by_ext_id[ext_id][object_type]
        return None

    def _handle_analyst_data(self, *stix_objects: tuple[_STIX_OBJECT_TYPING],
                             data_layer: _MISP_DATA_LAYER = None):
        if data_layer is None:
            data_layer = self._misp_event
        for note in data_layer.get('Note', []):
            self._handle_note_data(note, *stix_objects)
        for opinion in data_layer.get('Opinion', []):
            self._handle_opinion_data(opinion, *stix_objects)

    def _handle_object_analyst_data(self, misp_object: MISPObject | dict,
                                    *stix_objects: tuple[_STIX_OBJECT_TYPING]):
        self._handle_analyst_data(*stix_objects, data_layer=misp_object)
        for attribute in misp_object['Attribute']:
            self._handle_analyst_data(*stix_objects, data_layer=attribute)

    def _handle_relationships(self):
        for relationship in self.relationships:
            if relationship.get('undefined_target_ref'):
                target_ref = self._find_target_uuid(
                    relationship.pop('undefined_target_ref')
                )
                if target_ref is None:
                    continue
                relationship['target_ref'] = target_ref
            if relationship.get('id') is None:
                relationship_id = self._create_v5_uuid(
                    ' - '.join(
                        relationship[field] for field in
                        ('source_ref', 'relationship_type', 'target_ref')
                    )
                )
                relationship['id'] = f'relationship--{relationship_id}'
            getattr(self, self._results_handling_method)(
                self._create_relationship(relationship)
            )

    def _handle_sightings(self, sightings: list, *reference_ids: tuple[str]):
        references = self._handle_sighting_references(reference_ids)
        for sighting in sightings:
            sighting_type = sighting.get('type')
            if sighting_type == '0':
                sighting_args = {
                    'id': f"sighting--{sighting['uuid']}",
                    'type': 'sighting', **references
                }
                self._allow_custom_references(sighting_args, reference_ids)
                if sighting.get('date_sighting', ''):
                    date_sighting = self._datetime_from_timestamp(
                        sighting['date_sighting']
                    )
                    sighting_args.update(
                        {'created': date_sighting, 'modified': date_sighting}
                    )
                if sighting.get('Organisation', {}):
                    sighting_args['where_sighted_refs'] = [
                        self._handle_sighting_identity(
                            sighting['Organisation']['uuid'],
                            sighting['Organisation']['name']
                        )
                    ]
                if sighting.get('source', ''):
                    self._set_sighting_source(sighting_args, sighting['source'])
                getattr(self, self._results_handling_method)(
                    self._create_sighting(sighting_args)
                )
            elif sighting_type == '1':
                self._handle_opinion_object(sighting, reference_ids)

    def _handle_sighting_identity(self, uuid: str, name: str) -> str:
        identity_id = f'identity--{uuid}'
        if identity_id not in self.unique_ids:
            self._handle_identity(identity_id, name)
        return identity_id

    def _handle_sighting_references(self, reference_ids: tuple[str]) -> dict:
        if len(reference_ids) == 1:
            return {'sighting_of_ref': reference_ids[0]}
        sighting_references = {'observed_data_refs': []}
        for reference_id in reference_ids:
            if reference_id.startswith('observed-data--'):
                sighting_references['observed_data_refs'].append(reference_id)
                continue
            if sighting_references.get('sighting_of_ref') is None:
                sighting_references['sighting_of_ref'] = reference_id
                continue
            self._multiple_sighting_of_ref_error(reference_ids)
            break
        return sighting_references

    def _parse_event_report_references(
            self, event_report: MISPEventReport | dict):
        references = dict.fromkeys(
            reference.split('(')[1][:-1]
            for feature in ('attribute', 'object')
            for reference in re.findall(
                _event_report_regex % feature, event_report['content']
            )
        )
        for reference in references:
            if reference in self._event_report_matching:
                yield from self._event_report_matching[reference]

    ############################################################################
    #                       ATTRIBUTES PARSING FUNCTIONS                       #
    ############################################################################

    def _resolve_attribute(self, attribute: MISPAttribute | dict):
        attribute_type = attribute['type']
        try:
            to_call = self._mapping.attribute_types_mapping(attribute_type)
            if to_call is not None:
                getattr(self, to_call)(attribute)
            else:
                self._parse_custom_attribute(attribute)
                self._attribute_not_mapped_warning(attribute_type)
        except InvalidHashValueError:
            self._invalid_attribute_hash_value_error(attribute)
            self._parse_custom_attribute(attribute)
        except Exception as exception:
            self._attribute_error(attribute, exception)

    def _handle_attribute_analyst_fields(
            self, attribute: MISPAttribute | dict,
            *stix_objects: tuple[_STIX_OBJECT_TYPING]):
        self._handle_analyst_data(*stix_objects, data_layer=attribute)
        if attribute.get('Sighting'):
            self._handle_sightings(
                attribute['Sighting'], *(obj['id'] for obj in stix_objects)
            )

    def _handle_attribute_indicator(
            self, attribute: MISPAttribute | dict, pattern: str,
            standalone: Optional[bool] = False,
            **kwargs: Optional[dict]) -> _INDICATOR_TYPING:
        indicator_id = self._parse_stix_object_id(
            'attribute', 'indicator', attribute
        )
        indicator_arguments = {
            'id': indicator_id, 'type': 'indicator',
            'labels': self._create_labels(attribute), 'pattern': pattern,
            'kill_chain_phases': self._create_killchain(attribute['category']),
            **self._handle_indicator_time_fields(attribute),
            **self.shared_args, **kwargs
        }
        if attribute.get('comment'):
            indicator_arguments['description'] = attribute['comment']
        markings = self._handle_attribute_tags_and_galaxies(
            attribute, indicator_arguments, standalone=standalone
        )
        if markings:
            self._handle_markings(indicator_arguments, markings)
        indicator = self._create_indicator(indicator_arguments)
        getattr(self, self._results_handling_method)(indicator)
        return indicator

    def _handle_attribute_observable(
            self, attribute: MISPAttribute | dict,
            observable: dict | list) -> _OBSERVED_DATA_TYPING:
        observable_id = self._parse_stix_object_id(
            'attribute', 'observed-data', attribute
        )
        observable_args = {
            'id': observable_id, 'type': 'observed-data',
            'labels': self._create_labels(attribute), 'number_observed': 1,
            'allow_custom': True, **self.shared_args,
            **self._handle_observable_time_fields(attribute),
        }
        markings = self._handle_attribute_tags_and_galaxies(
            attribute, observable_args
        )
        if markings:
            self._handle_markings(observable_args, markings)
        observed_data = self._create_observed_data(observable_args, observable)
        return observed_data

    def _handle_attribute_tags_and_galaxies(
            self, attribute: MISPAttribute | dict,
            object_args: dict, standalone: Optional[bool] = True) -> tuple:
        if attribute.get('Galaxy'):
            # The Indicator of an Indicator and Observed Data pair reaches the
            # galaxy clusters through the Observed Data, which alone converts
            # them, but drops their tags all the same
            tag_names: list = []
            for galaxy in attribute['Galaxy']:
                if standalone:
                    galaxy_type = galaxy['type']
                    to_call = self._mapping.galaxy_types_mapping(galaxy_type)
                    if to_call is not None:
                        getattr(self, to_call.format('attribute'))(
                            galaxy, object_args
                        )
                    else:
                        self._handle_undefined_attribute_galaxy(
                            galaxy, object_args
                        )
                tag_names.extend(self._quick_fetch_tag_names(galaxy))
            return tuple(
                tag['name'] for tag in attribute.get('Tag', [])
                if tag['name'] not in tag_names
            )
        return tuple(tag['name'] for tag in attribute.get('Tag', []))

    @staticmethod
    def _parse_AS_value(value: Union[int, str]) -> int:
        # pymisp validation gives an asdot value (`AS1.2`) as the integer it
        # denotes
        if isinstance(value, int):
            return value
        value = ''.join(
            digit for digit in value if digit.isnumeric() or digit == '.'
        )
        return int(value)

    def _parse_attachment_attribute(
            self, attribute: MISPAttribute | dict):
        if attribute.get('data'):
            observed_data = self._parse_attachment_attribute_observable(attribute)
            stix_objects = [observed_data]
            to_ids = self._mapping.to_ids_default_value(attribute['type'])
            if attribute.get('to_ids', to_ids):
                value = self._handle_value_for_pattern(attribute['value'])
                file_pattern = self._create_filename_pattern(value)
                data = attribute['data']
                if not isinstance(data, str):
                    data = b64encode(data.getvalue()).decode()
                data_pattern = self._create_content_ref_pattern(
                    self._handle_value_for_pattern(data)
                )
                pattern = f"[{file_pattern} AND {data_pattern}]"
                indicator = self._handle_attribute_indicator(attribute, pattern)
                self._parse_indicator_relationship(
                    indicator.id, observed_data.id, indicator.modified
                )
                stix_objects.append(indicator)
            self._handle_attribute_analyst_fields(attribute, *stix_objects)
        else:
            self._parse_filename_attribute(attribute)

    def _parse_autonomous_system_attribute(
            self, attribute: MISPAttribute | dict):
        # A custom property on the observable is not read back: a number the
        # native property would rewrite takes the whole attribute custom
        record = self._attribute_record(attribute)
        if not self._native_integer(attribute['value'], 'AS', record):
            return self._parse_custom_attribute(attribute)
        observed_data = self._parse_autonomous_system_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            pattern = f"[{self._create_AS_pattern(value)}]"
            indicator = self._handle_attribute_indicator(attribute, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_campaign_name_attribute(
            self, attribute: MISPAttribute | dict):
        campaign_id = self._parse_stix_object_id(
            'attribute', 'campaign', attribute
        )
        timestamp = self._parse_timestamp_value(attribute)
        campaign_args = {
            'id': campaign_id, 'type': 'campaign', 'name': attribute['value'],
            'created': timestamp, 'modified': timestamp,
            'labels': self._create_labels(attribute), **self.shared_args
        }
        markings = self._handle_attribute_tags_and_galaxies(
            attribute, campaign_args
        )
        if markings:
            self._handle_markings(campaign_args, markings)
        campaign = self._create_campaign(campaign_args)
        getattr(self, self._results_handling_method)(campaign)
        self._handle_analyst_data(campaign, data_layer=attribute)
        if attribute.get('Sighting'):
            self._handle_sightings(attribute['Sighting'], campaign_id)

    def _parse_custom_attribute(self, attribute: MISPAttribute | dict):
        custom_id = self._parse_stix_object_id(
            'attribute', self._custom_object_type('attribute'), attribute
        )
        timestamp = self._parse_timestamp_value(attribute)
        custom_args = {
            'id': custom_id, 'labels': self._create_labels(attribute),
            'created': timestamp, 'modified': timestamp,
            **self._create_custom_attribute_args(attribute), **self.shared_args
        }
        markings = self._handle_attribute_tags_and_galaxies(
            attribute, custom_args
        )
        if markings:
            self._handle_markings(custom_args, markings)
        custom_attribute = self._create_custom_attribute(custom_args)
        getattr(self, self._results_handling_method)(custom_attribute)
        self._handle_analyst_data(custom_attribute, data_layer=attribute)
        if attribute.get('Sighting'):
            self._handle_sightings(attribute['Sighting'], custom_id)

    def _parse_domain_attribute(self, attribute: MISPAttribute | dict):
        observed_data = self._parse_domain_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            pattern = f"[{self._create_domain_pattern(value)}]"
            indicator = self._handle_attribute_indicator(attribute, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_domain_ip_attribute(self, attribute: MISPAttribute | dict):
        if not any(s in attribute['value'] for s in self.composite_separators):
            self._composite_attribute_value_warning(
                attribute['type'], attribute['value']
            )
            return self._parse_custom_attribute(attribute)
        observed_data = self._parse_domain_ip_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            for separator in self.composite_separators:
                if separator in value:
                    domain, ip = value.split(separator)
                    domain_pattern = self._create_domain_pattern(domain)
                    resolving_ref = self._create_domain_resolving_pattern(ip)
                    pattern = f"[{domain_pattern} AND {resolving_ref}]"
                    indicator = self._handle_attribute_indicator(attribute, pattern)
                    self._parse_indicator_relationship(
                        indicator.id, observed_data.id, indicator.modified
                    )
                    stix_objects.append(indicator)
                    break
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_email_attachment_attribute(
            self, attribute: MISPAttribute | dict):
        observed_data = self._parse_email_attachment_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute,
                f"[email-message:body_multipart[*].body_raw_ref.name = '{value}']"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_email_attribute(self, attribute: MISPAttribute | dict):
        observed_data = self._parse_email_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute, f"[email-addr:value = '{value}']"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_email_body_attribute(
            self, attribute: MISPAttribute | dict):
        observed_data = self._parse_email_body_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute, f"[email-message:body = '{value}']"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_email_destination_attribute(
            self, attribute: MISPAttribute | dict):
        observed_data = self._parse_email_destination_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute, f"[email-message:to_refs[*].value = '{value}']"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_email_header_attribute(
            self, attribute: MISPAttribute | dict):
        observed_data = self._parse_email_header_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute, f"[email-message:received_lines = '{value}']"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_email_reply_to_attribute(
            self, attribute: MISPAttribute | dict):
        observed_data = self._parse_email_reply_to_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute,
                f"[email-message:additional_header_fields.reply_to = '{value}']"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_email_source_attribute(
            self, attribute: MISPAttribute | dict):
        observed_data = self._parse_email_source_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute, f"[email-message:from_ref.value = '{value}']"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_email_subject_attribute(
            self, attribute: MISPAttribute | dict):
        observed_data = self._parse_email_subject_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute, f"[email-message:subject = '{value}']"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_email_x_mailer_attribute(
            self, attribute: MISPAttribute | dict):
        observed_data = self._parse_email_x_mailer_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute,
                f"[email-message:additional_header_fields.x_mailer = '{value}']"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_filename_attribute(self, attribute: MISPAttribute | dict):
        observed_data = self._parse_filename_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute, f"[{self._create_filename_pattern(value)}]"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_github_username_attribute_indicator(
            self, attribute: MISPAttribute | dict) -> _INDICATOR_TYPING:
        prefix = 'user-account:account'
        value = self._handle_value_for_pattern(attribute['value'])
        return self._handle_attribute_indicator(
            attribute,
            f"[{prefix}_type = 'github' AND {prefix}_login = '{value}']",
            standalone=True
        )

    def _parse_hash_attribute(self, attribute: MISPAttribute | dict):
        observed_data = self._parse_hash_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            hash_value = self._create_hash_pattern(
                attribute['type'], attribute['value']
            )
            indicator = self._handle_attribute_indicator(
                attribute, f"[{hash_value}]"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_hash_composite_attribute(
            self, attribute: MISPAttribute | dict,
            hash_type: Optional[str] = None):
        if not any(s in attribute['value'] for s in self.composite_separators):
            self._composite_attribute_value_warning(
                attribute['type'], attribute['value']
            )
            filename_pattern = self._create_filename_pattern(
                attribute['value']
            )
            indicator = self._handle_attribute_indicator(
                attribute, f"[{filename_pattern}]",
                standalone=True
            )
            self._handle_attribute_analyst_fields(attribute, indicator)
            return
        observed_data = self._parse_hash_composite_attribute_observable(
            attribute, hash_type=hash_type
        )
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            for separator in self.composite_separators:
                if separator in value:
                    if hash_type is None:
                        hash_type = attribute['type'].split('|')[1]
                    pattern = self._create_filename_hash_pattern(
                        hash_type, value, separator
                    )
                    indicator = self._handle_attribute_indicator(
                        attribute, f"[{pattern}]"
                    )
                    self._parse_indicator_relationship(
                        indicator.id, observed_data.id, indicator.modified
                    )
                    stix_objects.append(indicator)
                    break
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_hostname_port_attribute(
            self, attribute: MISPAttribute | dict):
        separator = next(
            (s for s in self.composite_separators if s in attribute['value']),
            None
        )
        if separator is None:
            self._composite_attribute_value_warning(
                attribute['type'], attribute['value']
            )
            return self._parse_custom_attribute(attribute)
        if not self._native_port(attribute, separator):
            return self._parse_custom_attribute(attribute)
        observed_data = self._parse_hostname_port_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            for separator in self.composite_separators:
                if separator in value:
                    hostname, port = value.split(separator)
                    hostname_pattern = self._create_domain_pattern(hostname)
                    port_pattern = self._create_port_pattern(port)
                    indicator = self._handle_attribute_indicator(
                        attribute, f"[{hostname_pattern} AND {port_pattern}]"
                    )
                    self._parse_indicator_relationship(
                        indicator.id, observed_data.id, indicator.modified
                    )
                    stix_objects.append(indicator)
                    break
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_http_method_attribute(
            self, attribute: MISPAttribute | dict):
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            prefix = "network-traffic:extensions.'http-request-ext'"
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute, f"[{prefix}.request_method = '{value}']",
                standalone=True
            )
            self._handle_attribute_analyst_fields(attribute, indicator)
        else:
            self._parse_custom_attribute(attribute)

    def _parse_ip_attribute(self, attribute: MISPAttribute | dict):
        observed_data = self._parse_ip_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            ip_type = attribute['type'].split('-')[1]
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute, f"[{self._create_ip_pattern(ip_type, value)}]"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_ip_port_attribute(self, attribute: MISPAttribute | dict):
        separator = next(
            (s for s in self.composite_separators if s in attribute['value']),
            None
        )
        if separator is None:
            self._composite_attribute_value_warning(
                attribute['type'], attribute['value']
            )
            return self._parse_custom_attribute(attribute)
        if not self._native_port(attribute, separator):
            return self._parse_custom_attribute(attribute)
        observed_data = self._parse_ip_port_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            for separator in self.composite_separators:
                if separator in value:
                    ip_type = attribute['type'].split('|')[0].split('-')[1]
                    ip_value, port_value = value.split(separator)
                    ip_pattern = self._create_ip_pattern(ip_type, ip_value)
                    port_pattern = self._create_port_pattern(
                        port_value, ip_type=ip_type
                    )
                    indicator = self._handle_attribute_indicator(
                        attribute, f"[{ip_pattern} AND {port_pattern}]"
                    )
                    self._parse_indicator_relationship(
                        indicator.id, observed_data.id, indicator.modified
                    )
                    stix_objects.append(indicator)
                    break
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_mac_address_attribute(
            self, attribute: MISPAttribute | dict):
        observed_data = self._parse_mac_address_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute, f"[mac-addr:value = '{value}']"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_malware_sample_attribute(
            self, attribute: MISPAttribute | dict):
        if attribute.get('data'):
            observed_data = self._parse_malware_sample_attribute_observable(attribute)
            stix_objects = [observed_data]
            to_ids = self._mapping.to_ids_default_value(attribute['type'])
            if attribute.get('to_ids', to_ids):
                value = self._handle_value_for_pattern(attribute['value'])
                data = attribute['data']
                if not isinstance(data, str):
                    data = b64encode(data.getvalue()).decode()
                pattern = [
                    self._create_content_ref_pattern(
                        self._handle_value_for_pattern(data)
                    )
                ]
                for separator in self.composite_separators:
                    if separator in value:
                        pattern.append(
                            self._create_filename_hash_pattern(
                                'md5', value, separator
                            )
                        )
                        break
                else:
                    self._composite_attribute_value_warning(
                        attribute['type'], attribute['value']
                    )
                pattern.append(
                    self._mapping.malware_sample_additional_pattern_values()
                )
                indicator = self._handle_attribute_indicator(
                    attribute, f"[{' AND '.join(pattern)}]"
                )
                self._parse_indicator_relationship(
                    indicator.id, observed_data.id, indicator.modified
                )
                stix_objects.append(indicator)
            self._handle_attribute_analyst_fields(attribute, *stix_objects)
        else:
            self._parse_hash_composite_attribute(attribute, hash_type='md5')

    def _parse_mutex_attribute(self, attribute: MISPAttribute | dict):
        observed_data = self._parse_mutex_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute, f"[mutex:name = '{value}']"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_port_attribute(self, attribute: MISPAttribute | dict):
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute, f"[network-traffic:dst_port = '{value}']",
                standalone=True
            )
            self._handle_attribute_analyst_fields(attribute, indicator)
        else:
            self._parse_custom_attribute(attribute)

    def _parse_regkey_attribute(self, attribute: MISPAttribute | dict):
        observed_data = self._parse_regkey_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._sanitise_registry_key_value(
                self._handle_value_for_pattern(attribute['value'])
            )
            indicator = self._handle_attribute_indicator(
                attribute, f"[{self._create_regkey_pattern(value)}]"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_regkey_value_attribute(
            self, attribute: MISPAttribute | dict):
        # MISP stores a regkey|value with exactly one `|`
        if '|' not in attribute['value']:
            self._composite_attribute_value_warning(
                attribute['type'], attribute['value']
            )
            value = self._sanitise_registry_key_value(
                self._handle_value_for_pattern(attribute["value"])
            )
            indicator = self._handle_attribute_indicator(
                attribute, f"[{self._create_regkey_pattern(value)}]",
                standalone=True
            )
            self._handle_attribute_analyst_fields(attribute, indicator)
            return
        observed_data = self._parse_regkey_value_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._sanitise_registry_key_value(
                self._handle_value_for_pattern(attribute['value'])
            )
            key, data = value.split('|')
            key_pattern = self._create_regkey_pattern(key)
            indicator = self._handle_attribute_indicator(
                attribute,
                f'[{key_pattern} AND windows-registry-key:values.data'
                f" = '{data.strip()}']"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_size_in_bytes_attribute(
            self, attribute: MISPAttribute | dict):
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute, f"[file:size = '{value}']", standalone=True
            )
            self._handle_attribute_analyst_fields(attribute, indicator)
        else:
            self._parse_custom_attribute(attribute)

    def _parse_url_attribute(self, attribute: MISPAttribute | dict):
        observed_data = self._parse_url_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute, f"[url:value = '{value}']"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    def _parse_user_agent_attribute(
            self, attribute: MISPAttribute | dict):
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            prefix = "network-traffic:extensions.'http-request-ext'"
            value = self._handle_value_for_pattern(attribute['value'])
            indicator = self._handle_attribute_indicator(
                attribute,
                f"[{prefix}.request_header.'User-Agent' = '{value}']",
                standalone=True
            )
            self._handle_attribute_analyst_fields(attribute, indicator)
        else:
            self._parse_custom_attribute(attribute)

    def _parse_vulnerability_attribute(
            self, attribute: MISPAttribute | dict):
        vulnerability_id = self._parse_stix_object_id(
            'attribute', 'vulnerability', attribute
        )
        timestamp = self._parse_timestamp_value(attribute)
        vulnerability_args = {
            'id': vulnerability_id, 'type': 'vulnerability',
            'name': attribute['value'], 'created': timestamp,
            'modified': timestamp,'labels': self._create_labels(attribute),
            **self.shared_args, 'external_references': [
                self._get_vulnerability_references(attribute['value'])
            ]
        }
        markings = self._handle_attribute_tags_and_galaxies(
            attribute, vulnerability_args
        )
        if markings:
            self._handle_markings(vulnerability_args, markings)
        vulnerability = self._create_vulnerability(vulnerability_args)
        getattr(self, self._results_handling_method)(vulnerability)
        self._handle_analyst_data(vulnerability, data_layer=attribute)
        if attribute.get('Sighting'):
            self._handle_sightings(attribute['Sighting'], vulnerability_id)

    def _parse_x509_fingerprint_attribute(
            self, attribute: MISPAttribute | dict):
        observed_data = self._parse_x509_fingerprint_attribute_observable(attribute)
        stix_objects = [observed_data]
        to_ids = self._mapping.to_ids_default_value(attribute['type'])
        if attribute.get('to_ids', to_ids):
            hash_type = self._mapping.hash_pattern_mapping(
                attribute['type'].split('-')[-1].upper()
            )
            value = ''.join(
                character for character in attribute['value']
                if character.isalnum()
            )
            if not self._check_hash_value(hash_type, value):
                raise InvalidHashValueError(
                    f'Invalid {hash_type} hash value: {value}'
                )
            indicator = self._handle_attribute_indicator(
                attribute,
                f"[x509-certificate:hashes.{self._quote_segment(hash_type)} = '{value}']"
            )
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_attribute_analyst_fields(attribute, *stix_objects)

    ############################################################################
    #                      MISP OBJECTS PARSING FUNCTIONS                      #
    ############################################################################

    def _resolve_object(self, misp_object: MISPObject | dict):
        self._current_misp_object = misp_object
        try:
            object_name = misp_object['name']
            to_call = self._mapping.objects_mapping(object_name)
            if to_call is None:
                self._parse_custom_object(misp_object)
                self._object_not_mapped_warning(object_name)
                return
            try:
                getattr(self, to_call)(misp_object)
            except _UnbuildableRecordError:
                self._parse_custom_object(misp_object)
        except Exception as exception:
            self._object_error(misp_object, exception)

    def _resolve_objects(self):
        for misp_object in self._misp_event['Object']:
            self._resolve_object(misp_object)

    def _extract_multiple_indicator_object_attributes(
            self, attributes: list) -> dict:
        attributes_dict = defaultdict(list)
        for attribute in attributes:
            to_ids = self._mapping.to_ids_default_value(attribute['type'])
            if not attribute.get('to_ids', to_ids):
                continue
            value = self._handle_value_for_pattern(attribute['value'])
            attributes_dict[attribute['object_relation']].append(value)
        return attributes_dict

    def _extract_multiple_indicator_object_attributes_with_data(
            self, attributes: list, with_data: Optional[tuple] = ()) -> dict:
        attributes_dict = defaultdict(list)
        for attribute in attributes:
            to_ids = self._mapping.to_ids_default_value(attribute['type'])
            if not attribute.get('to_ids', to_ids):
                continue
            relation = attribute['object_relation']
            value = self._handle_value_for_pattern(attribute['value'])
            if relation in with_data and attribute.get('data'):
                data = self._handle_value_for_pattern(attribute['data'])
                value = (value, data)
            attributes_dict[relation].append(value)
        return attributes_dict

    def _handle_non_indicator_object(
            self, misp_object: MISPObject | dict, object_args: dict,
            object_type: str, killchain: bool = False):
        object_id = self._parse_stix_object_id(
            'object', object_type, misp_object
        )
        timestamp = self._parse_timestamp_value(misp_object)
        object_args.update(
            {
                'id': object_id, 'type': object_type, **self.shared_args,
                'created': timestamp, 'modified': timestamp,
                'labels': self._create_object_labels(misp_object)
            }
        )
        if killchain:
            object_args['kill_chain_phases'] = self._create_killchain(
                misp_object['meta-category']
            )
        markings = self._handle_object_tags_and_galaxies(
            misp_object, object_args
        )
        if markings:
            self._handle_markings(object_args, markings)
        if misp_object.get('ObjectReference'):
            self._parse_object_relationships(
                misp_object['ObjectReference'], object_args
            )
        feature = f"_create_{object_type.replace('-', '_')}"
        stix_object = getattr(self, feature)(object_args)
        getattr(self, self._results_handling_method)(stix_object)
        self._handle_object_analyst_fields(misp_object, stix_object)

    def _handle_object_analyst_fields(
            self, misp_object: MISPObject | dict,
            *stix_objects: tuple[_STIX_OBJECT_TYPING]):
        self._handle_object_analyst_data(misp_object, *stix_objects)
        sightings = [
            sighting for attribute in misp_object['Attribute']
            for sighting in attribute.get('Sighting', [])
        ]
        if sightings:
            self._handle_sightings(sightings, *(obj.id for obj in stix_objects))

    def _handle_object_indicator(self, misp_object: MISPObject | dict,
                                 pattern: list) -> _INDICATOR_TYPING:
        indicator_id = self._parse_stix_object_id(
            'object', 'indicator', misp_object
        )
        indicator_args = {
            'id': indicator_id, 'type': 'indicator',
            'pattern': f'[{" AND ".join(pattern)}]', 'allow_custom': True,
            'labels': self._create_object_labels(misp_object),
            **self._handle_indicator_time_fields(misp_object),
            **self.shared_args, 'kill_chain_phases': self._create_killchain(
                misp_object['meta-category']
            )
        }
        if misp_object.get('comment'):
            indicator_args['description'] = misp_object['comment']
        indicator = self._create_indicator(indicator_args)
        getattr(self, self._results_handling_method)(indicator)
        return indicator

    def _handle_object_observable(
            self, misp_object: MISPObject | dict,
            observable: dict | list) -> _OBSERVED_DATA_TYPING:
        observable_id = self._parse_stix_object_id(
            'object', 'observed-data', misp_object
        )
        observable_args = {
            'id': observable_id, 'type': 'observed-data',
            'labels': self._create_object_labels(misp_object),
            'number_observed': 1, 'allow_custom': True, **self.shared_args,
            **self._handle_observable_time_fields(misp_object),
        }
        markings = self._handle_object_tags_and_galaxies(
            misp_object, observable_args
        )
        if markings:
            self._handle_markings(observable_args, markings)
        if misp_object.get('ObjectReference'):
            self._parse_object_relationships(
                misp_object['ObjectReference'], observable_args
            )
        observed_data = self._create_observed_data(observable_args, observable)
        return observed_data

    def _handle_object_tags_and_galaxies(
            self, misp_object: MISPObject | dict,
            object_args: dict) -> tuple:
        tags, galaxies = self._extract_object_attribute_tags_and_galaxies(
            misp_object
        )
        if galaxies:
            tag_names = set()
            for galaxy_type, galaxy in galaxies.items():
                to_call = self._mapping.galaxy_types_mapping(galaxy_type)
                if to_call is not None:
                    getattr(self, to_call.format('attribute'))(
                        galaxy, object_args
                    )
                else:
                    self._handle_undefined_attribute_galaxy(
                        galaxy, object_args
                    )
                tag_names.update(self._quick_fetch_tag_names(galaxy))
            return tuple(tag for tag in tags if tag not in tag_names)
        return tuple(tags)

    def _handle_observable_multiple_properties(
            self, args: dict, attributes: dict, room: Optional[dict] = None):
        leftovers = {
            key: (
                values[0] if isinstance(values, list) and len(values) == 1
                else values
            )
            for key, values in attributes.items()
        }
        self._set_leftovers(args, leftovers, room=room)

    def _handle_observable_multiple_properties_with_data(
            self, args: dict, attributes: dict, name: str):
        leftovers = {}
        for key, values in attributes.items():
            if key in getattr(self._mapping, f"{name}_data_fields")():
                leftovers[key] = self._handle_custom_data_field(values)
                continue
            leftovers[key] = (
                values[0] if isinstance(values, list) and len(values) == 1
                else values
            )
        self._set_leftovers(args, leftovers)

    def _handle_observable_properties(
            self, args: dict, attributes: dict, room: Optional[dict] = None):
        self._set_leftovers(args, attributes, room=room)

    def _handle_parent_process_properties(self, args: dict, attributes: dict):
        parent_attributes = {
            '_'.join(key.split('-')[1:]): values
            for key, values in attributes.items()
        }
        self._handle_observable_multiple_properties(args, parent_attributes)

    def _handle_pattern_multiple_properties(
            self, attributes: dict, location: _PatternLocation) -> list:
        pattern = []
        for key, values in attributes.items():
            for value in values if isinstance(values, list) else [values]:
                pattern.extend(
                    self._handle_custom_data_pattern(location, key, value)
                )
        return pattern

    def _handle_pe_object_references(
            self, pe_object: MISPObject) -> tuple[bool, list]:
        to_ids = [self._fetch_ids_flag(pe_object.attributes)]
        section_uuids = self._fetch_included_reference_uuids(
            pe_object.get('ObjectReference', []), 'pe-section'
        )
        if section_uuids:
            for section_uuid in section_uuids:
                pe_section = self._objects_to_parse['pe-section'][section_uuid]
                to_ids.append(
                    self._fetch_ids_flag(pe_section['misp_object'].attributes)
                )
            return any(to_ids), section_uuids
        return any(to_ids), []

    def _parse_account_object(self, misp_object: MISPObject | dict):
        name = misp_object['name'].replace('-', '_')
        observed_data = self._parse_account_object_observable(misp_object, name)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes(
                    misp_object['Attribute']
                ),
                getattr(self._mapping, f"{name}_single_fields")()
            )
            if not attributes:
                return
            prefix = 'user-account'
            pattern = [f"{prefix}:account_type = '{name.split('_')[0]}'"]
            mapping = getattr(self._mapping, f"{name}_object_mapping")()
            for key, feature in mapping.items():
                if attributes.get(key):
                    pattern.append(
                        f"{prefix}:{feature} = '{attributes.pop(key)}'"
                    )
            self._restore_repeated_values(attributes, repeated)
            if attributes:
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation(prefix)
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_account_object_with_attachment(
            self, misp_object: MISPObject | dict):
        name = misp_object['name'].replace('-', '_')
        observed_data = self._parse_account_object_with_attachment_observable(
            misp_object, name
        )
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            prefix = 'user-account'
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes_with_data(
                    misp_object['Attribute'],
                    with_data=getattr(self._mapping, f"{name}_data_fields")()
                ),
                getattr(self._mapping, f"{name}_single_fields")()
            )
            pattern = [f"{prefix}:account_type = '{name.split('_')[0]}'"]
            mapping = getattr(self._mapping, f"{name}_object_mapping")()
            for key, feature in mapping.items():
                if attributes.get(key):
                    pattern.append(
                        f"{prefix}:{feature} = '{attributes.pop(key)}'"
                    )
            self._restore_repeated_values(attributes, repeated)
            if attributes:
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation(prefix)
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_android_app_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_android_app_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            prefix = 'software'
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes(
                    misp_object['Attribute']
                ),
                self._mapping.android_app_single_fields()
            )
            mapping = self._mapping.android_app_object_mapping()
            pattern = [
                f"{prefix}:{feature} = '{attributes.pop(key)}'"
                for key, feature in mapping.items() if attributes.get(key)
            ]
            self._restore_repeated_values(attributes, repeated)
            if attributes:
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation(prefix)
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_asn_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_asn_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            prefix = 'autonomous-system'
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes(
                    misp_object['Attribute']
                ),
                self._mapping.as_single_fields()
            )
            pattern = [self._create_AS_pattern(attributes.pop('asn'))]
            if attributes.get('description'):
                pattern.append(
                    f"{prefix}:name = '{attributes.pop('description')}'"
                )
            self._restore_repeated_values(attributes, repeated)
            if attributes:
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation(prefix)
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_attack_pattern_object(
            self, misp_object: MISPObject | dict):
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(misp_object['Attribute']),
            self._mapping.attack_pattern_single_fields()
        )
        attack_pattern_args = defaultdict(list)
        for key, field in self._mapping.attack_pattern_object_mapping().items():
            if attributes.get(key):
                attack_pattern_args[field] = attributes.pop(key)
        for feature in ('id', 'references'):
            if attributes.get(feature):
                for value in attributes.pop(feature):
                    reference = self._parse_attack_pattern_reference(
                        feature, value
                    )
                    attack_pattern_args['external_references'].append(reference)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties(
                attack_pattern_args, attributes
            )
        self._handle_non_indicator_object(
            misp_object, attack_pattern_args, 'attack-pattern', killchain=True
        )

    def _parse_attack_pattern_reference(self, feature: str, value: str) -> dict:
        source_name, key = self._mapping.attack_pattern_reference_mapping(
            feature
        )
        if feature == 'id':
            if 'CAPEC' not in value:
                value = f"CAPEC-{value}"
        else:
            if 'mitre' not in value:
                source_name = 'external_url'
        return {'source_name': source_name, key: value}

    def _parse_course_of_action_object(
            self, misp_object: MISPObject | dict):
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(misp_object['Attribute'])
        )
        course_of_action_args = {
            feature: attributes.pop(feature)
            for feature in self._mapping.course_of_action_object_mapping()
            if feature in attributes
        }
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_properties(
                course_of_action_args, attributes
            )
        self._handle_non_indicator_object(
            misp_object, course_of_action_args, 'course-of-action'
        )

    def _parse_cpe_asset_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_cpe_asset_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            prefix = 'software'
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes(
                    misp_object['Attribute']
                )
            )
            pattern = []
            for key, field in self._mapping.cpe_asset_object_mapping().items():
                if attributes.get(key):
                    pattern.append(
                        f"{prefix}:{field} = '{attributes.pop(key)}'"
                    )
            self._restore_repeated_values(attributes, repeated)
            if attributes:
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation(prefix)
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_credential_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_credential_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes(
                    misp_object['Attribute']
                ),
                self._mapping.credential_single_fields()
            )
            pattern = self._create_credential_pattern(attributes)
            self._restore_repeated_values(attributes, repeated)
            if attributes:
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation('user-account')
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_artifact_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_artifact_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            pattern = self._parse_artifact_object_pattern(misp_object)
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_artifact_object_pattern(
            self, misp_object: MISPObject | dict) -> list:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_indicator_object_attributes(
                misp_object['Attribute']
            )
        )
        pattern = []
        for hash_type in self._mapping.artifact_hash_types():
            if attributes.get(hash_type):
                try:
                    pattern.append(
                        self._create_hash_pattern(
                            hash_type, attributes.pop(hash_type),
                            prefix='artifact:hashes'
                        )
                    )
                except InvalidHashValueError:
                    self._invalid_object_hash_value_error(
                        hash_type, misp_object
                    )
        for key, feature in self._mapping.artifact_object_mapping().items():
            if attributes.get(key):
                pattern.append(
                    f"artifact:{feature} = '{attributes.pop(key)}'"
                )
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            pattern.extend(
                self._handle_pattern_multiple_properties(
                    attributes, _PatternLocation('artifact')
                )
            )
        return pattern

    def _parse_directory_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_directory_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            pattern = self._parse_directory_object_pattern(misp_object)
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_directory_object_pattern(
            self, misp_object: MISPObject | dict) -> list:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_indicator_object_attributes(
                misp_object['Attribute']
            )
        )
        pattern = []
        for key, feature in self._mapping.directory_object_mapping().items():
            if attributes.get(key):
                pattern.append(
                    f"directory:{feature} = '{attributes.pop(key)}'"
                )
        for key, feature in self._mapping.file_time_fields().items():
            if attributes.get(key):
                pattern.append(
                    f"directory:{feature} = '{attributes.pop(key)}'"
                )
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            pattern.extend(
                self._handle_pattern_multiple_properties(
                    attributes, _PatternLocation('directory')
                )
            )
        return pattern

    def _parse_custom_attachment(self, args: dict, *attachments: str | tuple):
        values = []
        for attachment in attachments:
            if isinstance(attachment, tuple):
                data = attachment[1]
                if not isinstance(data, str):
                    data = b64encode(data.getvalue()).decode()
                attachment = {'value': attachment[0], 'data': data}
            values.append(attachment)
        self._set_fixed_value(
            args, 'attachment', values[0] if len(values) == 1 else values
        )

    def _parse_custom_object(self, misp_object: MISPObject | dict):
        custom_id = self._parse_stix_object_id(
            'object', self._custom_object_type('object'), misp_object
        )
        timestamp = self._parse_timestamp_value(misp_object)
        custom_args = {
            'id': custom_id, 'created': timestamp, 'modified': timestamp,
            'labels': self._create_object_labels(misp_object),
            **self._create_custom_object_args(misp_object), **self.shared_args
        }
        markings = self._handle_object_tags_and_galaxies(
            misp_object, custom_args
        )
        if markings:
            self._handle_markings(custom_args, markings)
        if misp_object.get('ObjectReference'):
            self._parse_object_relationships(
                misp_object['ObjectReference'], custom_args
            )
        custom_object = self._create_custom_object(custom_args)
        getattr(self, self._results_handling_method)(custom_object)
        self._handle_object_analyst_fields(misp_object, custom_object)

    def _parse_domain_ip_object(self, misp_object: MISPObject | dict):
        case = self._fetch_domain_ip_object_case(misp_object['Attribute'])
        if case == 'exception':
            self._parse_custom_object(misp_object)
            self._required_fields_missing_warning('DomainName', 'domain-ip')
        else:
            observed_data = getattr(self, f'_parse_domain_ip_object_{case}')(
                misp_object
            )
            stix_objects = [observed_data]
            if self._fetch_ids_flag(misp_object['Attribute']):
                prefix = 'domain-name'
                attributes = self._extract_multiple_indicator_object_attributes(
                    misp_object['Attribute']
                )
                special_case = (
                    'domain' in attributes and 'hostname' in attributes
                )
                pattern = []
                for key, field in self._mapping.domain_ip_object_mapping().items():
                    if attributes.get(key):
                        if key == 'hostname' and special_case:
                            pattern.extend(
                                self._handle_pattern_multiple_properties(
                                    {key: attributes.pop(key)},
                                    _PatternLocation(prefix)
                                )
                            )
                            continue
                        for value in attributes.pop(key):
                            pattern.append(f"{prefix}:{field} = '{value}'")
                if attributes:
                    pattern.extend(
                        self._handle_pattern_multiple_properties(
                            attributes, _PatternLocation(prefix)
                        )
                    )
                indicator = self._handle_object_indicator(misp_object, pattern)
                self._parse_indicator_relationship(
                    indicator.id, observed_data.id, indicator.modified
                )
                stix_objects.append(indicator)
            self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_email_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_email_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            prefix = 'email-message'
            attributes = self._extract_multiple_indicator_object_attributes_with_data(
                misp_object['Attribute'],
                with_data=self._mapping.email_data_fields()
            )
            pattern = []
            for feature in ('to', 'cc', 'bcc'):
                if attributes.get(feature):
                    n = 0
                    display_names = self._parse_email_display_names(
                        attributes, feature
                    )
                    for value in attributes.pop(feature):
                        pattern.append(
                            f"{prefix}:{feature}_refs[{n}].value = '{value}'"
                        )
                        if value in display_names:
                            pattern.append(
                                f'{prefix}:{feature}_refs[{n}].display_name'
                                f" = '{display_names[value]}'"
                            )
                        n += 1
                    display_feature = f'{feature}-display-name'
                    if attributes.get(display_feature):
                        for display_name in attributes.pop(display_feature):
                            pattern.append(
                                f'{prefix}:{feature}_refs[{n}].display_name'
                                f" = '{display_name}'"
                            )
                            n += 1
            for key, feature in self._mapping.email_object_mapping().items():
                if attributes.get(key):
                    for value in attributes.pop(key):
                        pattern.append(f"{prefix}:{feature} = '{value}'")
            if attributes:
                n = 0
                for key in self._mapping.email_data_fields():
                    if not attributes.get(key):
                        continue
                    for name in attributes.pop(key):
                        feature = f'body_multipart[{n}]'
                        if isinstance(name, tuple):
                            name, data = name
                            pattern.append(
                                f'{prefix}:{feature}.body_raw_ref.payload_bin'
                                f" = '{data}'"
                            )
                        pattern.append(
                            f"{prefix}:{feature}.body_raw_ref.name = '{name}'"
                        )
                        pattern.append(
                            f"{prefix}:{feature}.content_disposition = '{key}'"
                        )
                        n += 1
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation(prefix)
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_employee_object(self, misp_object: MISPObject | dict):
        identity_args = self._parse_identity_args(misp_object, 'individual')
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(misp_object['Attribute']),
            self._mapping.employee_single_fields()
        )
        if 'full-name' not in attributes:
            name = [
                attributes.pop(key) for key in ('first-name', 'last-name')
                if attributes.get(key)
            ]
            if name:
                identity_args['name'] = ' '.join(name)
        for key, feature in self._mapping.employee_object_mapping().items():
            if attributes.get(key):
                identity_args[feature] = attributes.pop(key)
        contact_information = self._parse_contact_information(
            attributes, misp_object['name']
        )
        if contact_information:
            identity_args['contact_information'] = ' / '.join(
                contact_information
            )
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties(
                identity_args, attributes
            )
        if misp_object.get('ObjectReference'):
            self._parse_object_relationships(
                    misp_object['ObjectReference'], identity_args
                )
        identity = self._create_identity(identity_args)
        getattr(self, self._results_handling_method)(identity)
        self._handle_object_analyst_fields(misp_object, identity)

    def _parse_file_object(self, misp_object: MISPObject | dict):
        to_ids = self._fetch_ids_flag(misp_object['Attribute'])
        if misp_object.get('ObjectReference'):
            for reference in misp_object['ObjectReference']:
                if self._is_reference_included(reference, 'pe'):
                    self._objects_to_parse['file'][misp_object['uuid']] = {
                        'misp_object': misp_object,
                        'to_ids': to_ids, 'used': False
                    }
                    return
        observed_data = self._parse_file_object_observable(misp_object)
        stix_objects = [observed_data]
        if to_ids:
            pattern = self._parse_file_object_pattern(misp_object)
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_file_object_observable(
            self, misp_object: MISPObject | dict) -> _OBSERVED_DATA_TYPING:
        file_args, observable_objects = self._parse_file_observable_object(
            misp_object
        )
        self._handle_file_observable_objects(file_args, observable_objects)
        return self._handle_object_observable(misp_object, observable_objects)

    def _parse_file_object_pattern(
            self, misp_object: MISPObject | dict) -> list:
        prefix = 'file'
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_indicator_object_attributes_with_data(
                misp_object['Attribute'],
                with_data=self._mapping.file_data_fields()
            ),
            self._mapping.file_single_fields()
        )
        pattern = []
        for hash_type in self._mapping.hash_attribute_types():
            if attributes.get(hash_type):
                try:
                    pattern.append(
                        self._create_hash_pattern(
                            hash_type, attributes[hash_type]
                        )
                    )
                    del attributes[hash_type]
                except InvalidHashValueError:
                    self._invalid_object_hash_value_error(
                        hash_type, misp_object
                    )
        for key, feature in self._mapping.file_object_mapping().items():
            if attributes.get(key):
                for value in attributes.pop(key):
                    pattern.append(f"{prefix}:{feature} = '{value}'")
        for key, feature in self._mapping.file_time_fields().items():
            if attributes.get(key):
                pattern.append(f"{prefix}:{feature} = '{attributes.pop(key)}'")
        if attributes.get('path'):
            value = attributes.pop('path')
            pattern.append(f"{prefix}:parent_directory_ref.path = '{value}'")
        if attributes.get('malware-sample'):
            malware_sample = attributes.pop('malware-sample')
            try:
                pattern.append(
                    self._parse_malware_sample_object_attribute(malware_sample)
                )
            except InvalidHashValueError:
                self._invalid_object_hash_value_error(
                    'malware-sample', misp_object
                )
                attributes['malware-sample'] = malware_sample[1]
        if attributes.get('attachment'):
            value = attributes.pop('attachment')
            if isinstance(value, tuple):
                value, data = value
                if not isinstance(data, str):
                    data = b64encode(data.getvalue()).decode()
                filename_pattern = self._create_content_ref_filename_pattern(
                    value
                )
                data_pattern = self._create_content_ref_pattern(data)
                pattern.append(f'({data_pattern} AND {filename_pattern})')
            else:
                pattern.append(self._create_content_ref_filename_pattern(value))
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            pattern.extend(
                self._handle_pattern_multiple_properties(
                    attributes, _PatternLocation(prefix)
                )
            )
        return pattern

    def _parse_http_request_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_http_request_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            prefix = 'network-traffic'
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes(
                    misp_object['Attribute']
                ),
                self._mapping.http_request_single_fields()
            )
            patterns = []
            mapping = self._mapping.http_request_object_mapping('references')
            for key, feature in mapping.items():
                if attributes.get(key):
                    value = attributes.pop(key)
                    pattern = (
                        feature.format(self._define_address_type(value))
                        if 'ip-' in key else feature
                    )
                    patterns.append(f"({prefix}:{pattern} = '{value}')")
            extension = "extensions.'http-request-ext'"
            mapping = self._mapping.http_request_object_mapping(
                'request_extension'
            )
            for key, feature in mapping.items():
                if attributes.get(key):
                    patterns.append(
                        f'{prefix}:{extension}.{feature}'
                        f" = '{attributes.pop(key)}'"
                    )
            extension = f"{extension}.request_header"
            mapping = self._mapping.http_request_object_mapping(
                'request_header'
            )
            for key, feature in mapping.items():
                if attributes.get(key):
                    for value in attributes.pop(key):
                        patterns.append(
                            f"{prefix}:{extension}.{self._quote_segment(feature)} = '{value}'"
                        )
            self._restore_repeated_values(attributes, repeated)
            if attributes:
                patterns.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation('network-traffic')
                    )
                )
            indicator = self._handle_object_indicator(misp_object, patterns)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_hashlookup_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_hashlookup_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            pattern = self._parse_hashlookup_object_pattern(misp_object)
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_hashlookup_object_pattern(
            self, misp_object: MISPObject | dict) -> list:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_indicator_object_attributes(
                misp_object['Attribute']
            )
        )
        pattern = []
        for hash_relation in self._mapping.hashlookup_hash_types():
            if attributes.get(hash_relation):
                try:
                    pattern.append(
                        self._create_hash_pattern(
                            hash_relation, attributes.pop(hash_relation)
                        )
                    )
                except InvalidHashValueError:
                    self._invalid_object_hash_value_error(
                        hash_relation, misp_object
                    )
        if attributes.get('FileName'):
            pattern.append(
                self._create_filename_pattern(attributes.pop('FileName'))
            )
        if attributes.get('FileSize'):
            pattern.append(f"file:size = '{attributes.pop('FileSize')}'")
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            pattern.extend(
                self._handle_pattern_multiple_properties(
                    attributes, _PatternLocation('file')
                )
            )
        return pattern

    def _parse_image_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_image_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes_with_data(
                    misp_object['Attribute'],
                    with_data=self._mapping.image_data_fields()
                ),
                self._mapping.image_single_fields()
            )
            pattern = []
            if attributes.get('filename'):
                pattern.append(
                    self._create_filename_pattern(attributes.pop('filename'))
                )
            if attributes.get('attachment'):
                attachment = attributes.pop('attachment')
                if isinstance(attachment, tuple):
                    attachment, data = attachment
                    if not isinstance(data, str):
                        data = b64encode(data.getvalue()).decode()
                    pattern.append(self._create_content_ref_pattern(data))
                if '.' in attachment:
                    extension = attachment.split('.')[-1]
                    pattern.append(self._create_content_ref_pattern(
                        f'image/{extension}', 'mime_type')
                    )
                pattern.append(
                    self._create_content_ref_filename_pattern(attachment)
                )
            if attributes.get('url'):
                pattern.append(
                    self._create_content_ref_pattern(
                        attributes.pop('url'), 'url'
                    )
                )
            self._restore_repeated_values(attributes, repeated)
            if attributes:
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation('file')
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_intrusion_set_object(self, misp_object: MISPObject | dict):
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(misp_object['Attribute']),
            self._mapping.intrusion_set_single_fields()
        )
        mapping = self._mapping.intrusion_set_object_mapping
        intrusion_set_args = {
            feature: attributes.pop(key)
            for key, feature in mapping('features').items()
            if key in attributes
        }
        for key, feature in mapping('timeline').items():
            if attributes.get(key):
                intrusion_set_args[feature] = self._datetime_from_str(
                    attributes.pop(key)
                )
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties(
                intrusion_set_args, attributes
            )
        self._handle_non_indicator_object(
            misp_object, intrusion_set_args, 'intrusion-set'
        )

    def _parse_ip_port_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_ip_port_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            prefix = 'network-traffic'
            attributes = self._extract_multiple_indicator_object_attributes(
                misp_object['Attribute']
            )
            patterns = []
            ip_mapping = self._mapping.ip_port_object_mapping('ip_features')
            for key, pattern in ip_mapping.items():
                if attributes.get(key):
                    for ip_value in attributes.pop(key):
                        identifier = pattern.format(
                            self._define_address_type(ip_value)
                        )
                        patterns.append(
                            f"({prefix}:{identifier} = '{ip_value}')"
                        )
            domain_mapping = self._mapping.ip_port_object_mapping(
                'domain_features'
            )
            for key, pattern in domain_mapping.items():
                if attributes.get(key):
                    for domain_value in attributes.pop(key):
                        patterns.append(
                            f"({prefix}:{pattern} = '{domain_value}')"
                        )
            for asset in ('features', 'timeline'):
                mapping = self._mapping.ip_port_object_mapping(asset)
                for key, feature in mapping.items():
                    if attributes.get(key):
                        for value in attributes.pop(key):
                            patterns.append(f"{prefix}:{feature} = '{value}'")
            if attributes:
                patterns.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation(prefix)
                    )
                )
            indicator = self._handle_object_indicator(misp_object, patterns)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_legal_entity_object(self, misp_object: MISPObject | dict):
        identity_args = self._parse_identity_args(misp_object, 'organization')
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_data(
                misp_object['Attribute'],
                with_data=self._mapping.legal_entity_data_fields()
            ),
            self._mapping.legal_entity_single_fields()
        )
        for key, feature in self._mapping.legal_entity_object_mapping().items():
            if attributes.get(key):
                identity_args[feature] = attributes.pop(key)
        name = misp_object['name'].replace('-', '_')
        contact_info = self._parse_contact_information(attributes, name)
        if contact_info:
            identity_args['contact_information'] = ' / '.join(contact_info)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties_with_data(
                identity_args, attributes, name
            )
        if misp_object.get('ObjectReference'):
            self._parse_object_relationships(
                    misp_object['ObjectReference'], identity_args
                )
        identity = self._create_identity(identity_args)
        getattr(self, self._results_handling_method)(identity)
        self._handle_object_analyst_fields(misp_object, identity)

    def _parse_lnk_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_lnk_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            prefix = 'file'
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes_with_data(
                    misp_object['Attribute'],
                    with_data=self._mapping.lnk_data_fields()
                ),
                self._mapping.lnk_single_fields()
            )
            pattern = []
            for key, feature in self._mapping.lnk_time_fields().items():
                if attributes.get(key):
                    pattern.append(
                        f"{prefix}:{feature} = '{attributes.pop(key)}'"
                    )
            if attributes.get('filename'):
                for filename in attributes.pop('filename'):
                    pattern.append(f"{prefix}:name = '{filename}'")
            for feature in self._mapping.lnk_path_fields():
                if attributes.get(feature):
                    for value in attributes.pop(feature):
                        pattern.append(
                            f"{prefix}:parent_directory_ref.path = '{value}'"
                        )
            for hash_type in self._mapping.lnk_hash_types():
                if attributes.get(hash_type):
                    try:
                        pattern.append(
                            self._create_hash_pattern(
                                hash_type, attributes[hash_type]
                            )
                        )
                        del attributes[hash_type]
                    except InvalidHashValueError:
                        self._invalid_object_hash_value_error(
                            hash_type, misp_object
                        )
            if attributes.get('malware-sample'):
                malware_sample = attributes.pop('malware-sample')
                try:
                    pattern.append(
                        self._parse_malware_sample_object_attribute(
                            malware_sample
                        )
                    )
                except InvalidHashValueError:
                    self._invalid_object_hash_value_error(
                        'malware-sample', misp_object
                    )
                    attributes['malware-sample'] = malware_sample[1]
            for key, feature in self._mapping.lnk_object_mapping().items():
                if attributes.get(key):
                    pattern.append(
                        f"{prefix}:{feature} = '{attributes.pop(key)}'"
                    )
            self._restore_repeated_values(attributes, repeated)
            if attributes:
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation(prefix)
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_malware_object(self, misp_object: MISPObject | dict):
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(misp_object['Attribute']),
            self._mapping.malware_single_fields()
        )
        malware_args = {
            feature: attributes.pop(key)
            for key, feature in self._mapping.malware_object_mapping().items()
            if key in attributes
        }
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_properties(malware_args, attributes)
        self._handle_non_indicator_object(misp_object, malware_args, 'malware')

    def _parse_malware_sample_object_attribute(
            self, malware_sample: str | tuple) -> str:
        pattern = []
        if isinstance(malware_sample, tuple):
            malware_sample, data = malware_sample
            if not isinstance(data, str):
                data = b64encode(data.getvalue()).decode()
            pattern.append(self._create_content_ref_pattern(data))
        for separator in self.composite_separators:
            if separator in malware_sample:
                filename, md5 = malware_sample.split(separator)
                pattern.append(
                    self._create_content_ref_filename_pattern(filename)
                )
                if not self._check_hash_value('MD5', md5):
                    raise InvalidHashValueError(
                        f'Invalid MD5 hash value: {md5}'
                    )
                pattern.append(
                    self._create_content_ref_pattern(md5, 'hashes.MD5')
                )
                pattern.append(
                    self._mapping.malware_sample_additional_pattern_values()
                )
                break
        else:
            self._composite_attribute_value_warning(
                'malware-sample', malware_sample
            )
            pattern.append(
                self._create_content_ref_filename_pattern(malware_sample)
            )
        return f"({' AND '.join(pattern)})"

    def _parse_mutex_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_mutex_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            prefix = 'mutex'
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes(
                    misp_object['Attribute']
                )
            )
            pattern = []
            if attributes.get('name'):
                pattern.append(f"{prefix}:name = '{attributes.pop('name')}'")
            self._restore_repeated_values(attributes, repeated)
            if attributes:
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation(prefix)
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_netflow_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_netflow_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            prefix = 'network-traffic'
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes(
                    misp_object['Attribute']
                )
            )
            pattern = []
            for ref_type in ('src', 'dst'):
                reference = []
                feature = f'{prefix}:{ref_type}_ref'
                if attributes.get(f'ip-{ref_type}'):
                    ip_value = attributes.pop(f'ip-{ref_type}')
                    ip_type = self._define_address_type(ip_value)
                    reference.extend(
                        (
                            f"{feature}.type = '{ip_type}'",
                            f"{feature}.value = '{ip_value}'"
                        )
                    )
                if attributes.get(f'{ref_type}-as'):
                    # The pattern compares the value as MISP spelled it, a
                    # non canonical one too
                    value = attributes.pop(f'{ref_type}-as')
                    reference.append(
                        f"{feature}.belongs_to_refs[0].number = '{value}'"
                    )
                if reference:
                    pattern.append(f"({' AND '.join(reference)})")
            if attributes.get('protocol'):
                protocol = attributes.pop('protocol').lower()
                pattern.append(f"{prefix}:protocols[0] = '{protocol}'")
            for asset in ('features', 'timeline', 'extensions'):
                mapping = self._mapping.netflow_object_mapping(asset)
                for key, feature in mapping.items():
                    if attributes.get(key):
                        pattern.append(
                            f"{prefix}:{feature} = '{attributes.pop(key)}'"
                        )
            self._restore_repeated_values(attributes, repeated)
            if attributes:
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation('network-traffic')
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_network_connection_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_network_connection_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            prefix = 'network-traffic'
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes(
                    misp_object['Attribute']
                )
            )
            pattern = self._parse_network_references_pattern(attributes)
            mapping = self._mapping.network_connection_mapping('features')
            for key, feature in mapping.items():
                if attributes.get(key):
                    pattern.append(
                        f"{prefix}:{feature} = '{attributes.pop(key)}'"
                    )
            index = 0
            for key in self._mapping.network_connection_mapping('protocols'):
                if attributes.get(key):
                    protocol = attributes.pop(key).lower()
                    pattern.append(
                        f"{prefix}:protocols[{index}] = '{protocol}'"
                    )
                    index += 1
            self._restore_repeated_values(attributes, repeated)
            if attributes:
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation(prefix)
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_network_references_pattern(self, attributes: dict) -> list:
        pattern = []
        for key in ('src', 'dst'):
            feature = f'network-traffic:{key}_ref'
            if attributes.get(f'ip-{key}'):
                value = attributes.pop(f'ip-{key}')
                ip_type = self._define_address_type(value)
                pattern.append(
                    f"({feature}.type = '{ip_type}' AND "
                    f"{feature}.value = '{value}')"
                )
            if attributes.get(f'hostname-{key}'):
                value = attributes.pop(f'hostname-{key}')
                pattern.append(
                    f"({feature}.type = 'domain-name' AND "
                    f"{feature}.value = '{value}')"
                )
        return pattern

    def _parse_network_socket_object_pattern(
            self, object_attributes: list) -> list:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_indicator_object_attributes(
                object_attributes
            ),
            self._mapping.network_socket_single_fields()
        )
        prefix = 'network-traffic'
        pattern = self._parse_network_references_pattern(attributes)
        socket_mapping = self._mapping.network_socket_mapping('features')
        for key, feature in socket_mapping.items():
            if attributes.get(key):
                pattern.append(
                    f"{prefix}:{feature} = '{attributes.pop(key)}'"
                )
        if attributes.get('protocol'):
            protocol = attributes.pop('protocol').lower()
            pattern.append(
                f"{prefix}:protocols[0] = '{protocol}'"
            )
        prefix = f"{prefix}:extensions.'socket-ext'"
        extension_mapping = self._mapping.network_socket_mapping('extension')
        for key, feature in extension_mapping.items():
            if attributes.get(key):
                pattern.append(f"{prefix}.{feature} = '{attributes.pop(key)}'")
        if attributes.get('state'):
            for state in attributes.pop('state'):
                if state in self._mapping.network_socket_state_fields():
                    pattern.append(f"{prefix}.is_{state} = true")
                else:
                    attributes['state'].append(state)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            pattern.extend(
                self._handle_pattern_multiple_properties(
                    attributes, _PatternLocation('network-traffic')
                )
            )
        return pattern

    def _parse_news_agency_object(self, misp_object: MISPObject | dict):
        identity_args = self._parse_identity_args(misp_object, 'organization')
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_data(
                misp_object['Attribute'],
                with_data=self._mapping.news_agency_data_fields()
            ),
            self._mapping.news_agency_single_fields()
        )
        for key, feature in self._mapping.news_agency_object_mapping().items():
            if attributes.get(key):
                identity_args[feature] = attributes.pop(key)
        name = misp_object['name'].replace('-', '_')
        contact_info = self._parse_contact_information(attributes, name)
        if contact_info:
            identity_args['contact_information'] = ' / '.join(contact_info)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties_with_data(
                identity_args, attributes, name
            )
        if misp_object.get('ObjectReference'):
            self._parse_object_relationships(
                    misp_object['ObjectReference'], identity_args
                )
        identity = self._create_identity(identity_args)
        getattr(self, self._results_handling_method)(identity)
        self._handle_object_analyst_fields(misp_object, identity)

    def _parse_organization_object(self, misp_object: MISPObject | dict):
        identity_args = self._parse_identity_args(misp_object, 'organization')
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(misp_object['Attribute']),
            self._mapping.organization_single_fields()
        )
        for key, feature in self._mapping.organization_object_mapping().items():
            if attributes.get(key):
                identity_args[feature] = attributes.pop(key)
        contact_info = self._parse_contact_information(
            attributes,
            misp_object['name'].replace('-', '_')
        )
        if contact_info:
            identity_args['contact_information'] = ' / '.join(contact_info)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties(
                identity_args, attributes
            )
        if misp_object.get('ObjectReference'):
            self._parse_object_relationships(
                misp_object['ObjectReference'], identity_args
            )
        identity = self._create_identity(identity_args)
        getattr(self, self._results_handling_method)(identity)
        self._handle_object_analyst_fields(misp_object, identity)

    def _parse_person_object(self, misp_object: MISPObject | dict):
        identity_args = self._parse_identity_args(misp_object, 'individual')
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(misp_object['Attribute']),
            self._mapping.person_single_fields()
        )
        if 'full-name' not in attributes:
            name_features = ('first-name', 'middle-name', 'last-name')
            name = [
                attributes.pop(key) for key in name_features
                if attributes.get(key)
            ]
            if name:
                identity_args['name'] = ' '.join(name)
        for key, feature in self._mapping.person_object_mapping().items():
            if attributes.get(key):
                identity_args[feature] = attributes.pop(key)
        contact_information = self._parse_contact_information(
            attributes,
            misp_object['name']
        )
        if contact_information:
            identity_args['contact_information'] = ' / '.join(
                contact_information
            )
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties(
                identity_args, attributes
            )
        if misp_object.get('ObjectReference'):
            self._parse_object_relationships(
                misp_object['ObjectReference'], identity_args
            )
        identity = self._create_identity(identity_args)
        getattr(self, self._results_handling_method)(identity)
        self._handle_object_analyst_fields(misp_object, identity)

    def _parse_pe_extensions_observable(
            self, pe_object: dict, uuids: Optional[list] = None) -> tuple:
        # The room of the PE holds the rooms of its sections, by index: the
        # file builder attaches them to the file
        room = {}
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(pe_object['Attribute']),
            self._mapping.pe_object_single_fields()
        )
        non_canonical = self._pop_non_canonical_integers(
            attributes, ('number-sections', 'entrypoint-address'), pe_object
        )
        extension = defaultdict(list)
        for key, feature in self._mapping.pe_object_mapping('features').items():
            if attributes.get(key):
                extension[feature] = attributes.pop(key)
        optional_header = {}
        for key, feature in self._mapping.pe_object_mapping('header').items():
            if attributes.get(key):
                optional_header[feature] = attributes.pop(key)
        if optional_header:
            extension['optional_header'] = optional_header
        self._restore_non_canonical_numbers(attributes, non_canonical)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            with self._converting_nested_object(pe_object):
                self._handle_observable_multiple_properties(
                    extension, attributes, room=room
                )
        if uuids is not None:
            room['sections'] = []
            for section_uuid in uuids:
                section = defaultdict(dict)
                section_room = {}
                pe_section = self._objects_to_parse['pe-section'].get(
                    section_uuid
                )
                attributes, repeated = self._split_single_field_values(
                    self._extract_multiple_object_attributes(
                        pe_section['misp_object']['Attribute']
                    )
                )
                non_canonical = {
                    **self._pop_non_canonical_integers(
                        attributes, ('size-in-bytes',),
                        pe_section['misp_object']
                    ),
                    **self._pop_non_canonical_floats(
                        attributes, ('entropy',), pe_section['misp_object']
                    )
                }
                for key, feature in self._mapping.pe_section_mapping().items():
                    if attributes.get(key):
                        section[feature] = attributes.pop(key)
                for attribute_type in self._mapping.file_hash_main_types():
                    if attributes.get(attribute_type):
                        value = self._select_single_feature(
                            attributes, attribute_type
                        )
                        hash_type = self._define_hash_type(attribute_type)
                        if self._check_hash_value(hash_type, value):
                            section['hashes'][hash_type] = value
                        else:
                            self._invalid_object_hash_value_error(
                                attribute_type, pe_object
                            )
                            attributes[attribute_type].append(value)
                self._restore_non_canonical_numbers(attributes, non_canonical)
                self._restore_repeated_values(attributes, repeated)
                if attributes:
                    with self._converting_nested_object(
                            pe_section['misp_object']):
                        self._handle_observable_multiple_properties(
                            section, attributes, room=section_room
                        )
                extension['sections'].append(
                    self._create_windowsPESection(section)
                )
                room['sections'].append(section_room)
        pe_extension = self._create_PE_extension(extension)
        # The file holding an extension with custom content must allow it
        return pe_extension, pe_extension.has_custom, room

    def _parse_pe_extensions_pattern(
            self, pe_object: dict, uuids: Optional[list] = None) -> list:
        prefix = "file:extensions.'windows-pebinary-ext'"
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_indicator_object_attributes(
                pe_object['Attribute']
            ),
            self._mapping.pe_object_single_fields()
        )
        pattern = []
        for key, feature in self._mapping.pe_object_mapping('features').items():
            if attributes.get(key):
                pattern.append(f"{prefix}.{feature} = '{attributes.pop(key)}'")
        for key, feature in self._mapping.pe_object_mapping('header').items():
            if attributes.get(key):
                value = attributes.pop(key)
                pattern.append(
                    f"{prefix}.optional_header.{feature} = '{value}'"
                )
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            pattern.extend(
                self._handle_pattern_multiple_properties(
                    attributes, _PatternLocation(
                        'file', room_path=('windows_pebinary_ext',)
                    )
                )
            )
        if uuids is not None:
            for section_uuid in uuids:
                index = uuids.index(section_uuid)
                section_prefix = f"{prefix}.sections[{index}]"
                section_object = self._objects_to_parse['pe-section'][section_uuid]['misp_object']
                attributes, repeated = self._split_single_field_values(
                    self._extract_multiple_indicator_object_attributes(
                        section_object['Attribute']
                    )
                )
                for key, feature in self._mapping.pe_section_mapping().items():
                    if attributes.get(key):
                        value = attributes.pop(key)
                        pattern.append(
                            f"{section_prefix}.{feature} = '{value}'"
                        )
                for hash_type in self._mapping.pe_section_hash_types():
                    if attributes.get(hash_type):
                        try:
                            pattern.append(
                                self._create_hash_pattern(
                                    hash_type, attributes[hash_type],
                                    prefix=f'{section_prefix}.hashes'
                                )
                            )
                            del attributes[hash_type]
                        except InvalidHashValueError:
                            self._invalid_object_hash_value_error(
                                hash_type, section_object
                            )
                self._restore_repeated_values(attributes, repeated)
                if attributes:
                    pattern.extend(
                        self._handle_pattern_multiple_properties(
                            attributes, _PatternLocation(
                                'file', room_path=(
                                    'windows_pebinary_ext', 'sections', index
                                )
                            )
                        )
                    )
        return pattern

    def _parse_process_object_pattern(self, object_attributes: list) -> list:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_indicator_object_attributes(
                object_attributes
            ),
            self._mapping.process_single_fields()
        )
        prefix = 'process'
        pattern = []
        process_mapping = self._mapping.process_object_mapping('features')
        for key, feature in process_mapping.items():
            if attributes.get(key):
                pattern.append(f"{prefix}:{feature} = '{attributes.pop(key)}'")
        if attributes.get('image'):
            pattern.append(
                self._create_process_image_pattern(attributes.pop('image'))
            )
        parent_attributes = self._extract_parent_process_attributes(attributes)
        parent_mapping = self._mapping.process_object_mapping('parent')
        for key, feature in parent_mapping.items():
            if parent_attributes.get(key):
                value = parent_attributes.pop(key)
                pattern.append(f"{prefix}:parent_ref.{feature} = '{value}'")
        if parent_attributes:
            parent_attributes = {
                '_'.join(key.split('-')[1:]): values
                for key, values in parent_attributes.items()
            }
            pattern.extend(
                self._handle_pattern_multiple_properties(
                    parent_attributes,
                    _PatternLocation(prefix, reference_step='parent_ref')
                )
            )
        if attributes.get('child-pid'):
            index = 0
            for child_pid in attributes.pop('child-pid'):
                pattern.append(
                    f"{prefix}:child_refs[{index}].pid = '{child_pid}'"
                )
                index += 1
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            pattern.extend(
                self._handle_pattern_multiple_properties(
                    attributes, _PatternLocation(prefix)
                )
            )
        return pattern

    def _parse_registry_key_object(self, misp_object: MISPObject | dict):
        for reference in misp_object.get('ObjectReference', []):
            if self._is_reference_included(
                    reference, 'registry-key-value', ('contains',)):
                self._populate_objects_to_parse(misp_object)
                return
        self._parse_registry_key_object_standalone(misp_object)

    def _parse_registry_key_object_standalone(
            self, misp_object: MISPObject | dict):
        observed_data = self._parse_registry_key_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            prefix = 'windows-registry-key'
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes(
                    misp_object['Attribute']
                )
            )
            pattern = self._parse_regkey_key_values_pattern(
                attributes, prefix
            )
            values_prefix = f"{prefix}:values[0]"
            if attributes.get('data'):
                data = self._sanitise_registry_key_value(
                    attributes.pop('data').strip("'").strip('"')
                )
                pattern.append(f"{values_prefix}.data = '{data}'")
            attributes = {
                key: self._sanitise_registry_key_value(value)
                for key, value in attributes.items()
            }
            for key, feature in self._mapping.registry_key_mapping().items():
                if attributes.get(key):
                    pattern.append(
                        f"{values_prefix}.{feature} = '{attributes.pop(key)}'"
                    )
            self._restore_repeated_values(
                attributes, self._sanitise_further_registry_key_values(repeated)
            )
            if attributes:
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation(prefix)
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_script_object(self, misp_object: MISPObject | dict):
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_data(
                misp_object['Attribute'],
                with_data=self._mapping.script_data_fields()
            ),
            self._mapping.script_single_fields()
        )
        object_type = (
            'malware' if 'state' in attributes
            and 'Malicious' in attributes['state'] else 'tool'
        )
        mapping = getattr(self._mapping, f'script_to_{object_type}_mapping')
        object_args = {
            feature: attributes.pop(key)
            for key, feature in mapping().items()
            if key in attributes
        }
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties_with_data(
                object_args, attributes, misp_object['name']
            )
        self._handle_non_indicator_object(
            misp_object, object_args, object_type, killchain=True
        )

    def _parse_stix_pattern_object(self, misp_object: MISPObject | dict):
        indicator_args = {}
        custom_fields = defaultdict(list)
        for attribute in misp_object['Attribute']:
            relation = attribute['object_relation']
            feature = self._mapping.stix_pattern_object_mapping(relation)
            if feature is None:
                continue
            if feature in indicator_args:
                custom_fields[relation].append(attribute['value'])
                continue
            if relation == 'version':
                indicator_args[feature] = attribute['value'].strip(
                    'stixSTIX '
                )
                continue
            indicator_args[feature] = attribute['value']
        if custom_fields:
            self._handle_observable_multiple_properties(
                indicator_args, custom_fields
            )
        self._handle_patterning_object_indicator(misp_object, indicator_args)

    def _parse_url_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_url_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            prefix = 'url'
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes(
                    misp_object['Attribute']
                )
            )
            pattern = []
            if attributes.get('url'):
                pattern.append(f"{prefix}:value = '{attributes.pop('url')}'")
            self._restore_repeated_values(attributes, repeated)
            if attributes:
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation(prefix)
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_user_account_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_user_account_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            prefix = 'user-account'
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes_with_data(
                    misp_object['Attribute'],
                    with_data=self._mapping.user_account_data_fields()
                ),
                self._mapping.user_account_single_fields()
            )
            pattern = []
            for data_type in ('features', 'timeline'):
                mapping = self._mapping.user_account_object_mapping(data_type)
                for key, feature in mapping.items():
                    if attributes.get(key):
                        pattern.append(
                            f"{prefix}:{feature} = '{attributes.pop(key)}'"
                        )
            extension_prefix = f"{prefix}:extensions.'unix-account-ext'"
            mapping = self._mapping.user_account_object_mapping('extension')
            for key, feature in mapping.items():
                if attributes.get(key):
                    values = attributes.pop(key)
                    if isinstance(values, list):
                        for value in values:
                            pattern.append(
                                f"{extension_prefix}.{feature} = '{value}'"
                            )
                    else:
                        pattern.append(
                            f"{extension_prefix}.{feature} = '{values}'"
                        )
            self._restore_repeated_values(attributes, repeated)
            if attributes:
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation(prefix)
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _parse_vulnerability_object(self, misp_object: MISPObject | dict):
        vulnerability_args = defaultdict(list)
        attributes = self._extract_multiple_object_attributes(
            misp_object['Attribute']
        )
        if attributes.get('id'):
            vulnerability_args['name'] = attributes['id'][0]
            for vuln in attributes.pop('id'):
                reference = {
                    'external_id': vuln, 'source_name': (
                        'cve' if vuln.startswith('CVE') else 'vulnerability'
                    )
                }
                vulnerability_args['external_references'].append(reference)
        for feature in ('description', 'summary'):
            if attributes.get(feature):
                vulnerability_args['description'] = self._select_single_feature(
                    attributes, feature
                )
                break
        if attributes.get('references'):
            for reference in attributes.pop('references'):
                vulnerability_args['external_references'].append(
                    {'source_name': 'url', 'url': reference}
                )
        if attributes:
            self._handle_observable_multiple_properties(
                vulnerability_args, attributes
            )
        self._handle_non_indicator_object(
            misp_object, vulnerability_args, 'vulnerability'
        )

    def _parse_x509_object(self, misp_object: MISPObject | dict):
        observed_data = self._parse_x509_object_observable(misp_object)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(misp_object['Attribute']):
            prefix = 'x509-certificate'
            attributes, repeated = self._split_single_field_values(
                self._extract_multiple_indicator_object_attributes(
                    misp_object['Attribute']
                ),
                self._mapping.x509_single_fields()
            )
            pattern = []
            if attributes.get('self_signed'):
                value = attributes.pop('self_signed')
                pattern.append(
                    f"{prefix}:is_self_signed = '{value}'"
                )
            for attribute_type in self._mapping.x509_hash_fields():
                if attributes.get(attribute_type):
                    hash_type = self._mapping.hash_pattern_mapping(
                        self._define_hash_type(attribute_type.split('-')[-1])
                    )
                    valid_hash = self._check_hash_value(
                        hash_type, attributes[attribute_type]
                    )
                    if valid_hash:
                        value = attributes.pop(attribute_type)
                        pattern.append(
                            f"{prefix}:hashes.{self._quote_segment(hash_type)} = '{value}'"
                        )
                    else:
                        self._invalid_object_hash_value_error(
                            attribute_type, misp_object
                        )
            for data_type in ('features', 'timeline'):
                mapping = self._mapping.x509_object_mapping(data_type)
                for key, feature in mapping.items():
                    if attributes.get(key):
                        pattern.append(
                            f"{prefix}:{feature} = '{attributes.pop(key)}'"
                        )
            extension = []
            mapping = self._mapping.x509_object_mapping('extension')
            for key, feature in mapping.items():
                if attributes.get(key):
                    for value in attributes.pop(key):
                        extension.append(f"{feature}:{value}")
            if extension:
                name = ','.join(extension)
                pattern.append(
                    f'{prefix}:x509_v3_extensions.'
                    f"subject_alternative_name = '{name}'"
                )
            self._restore_repeated_values(attributes, repeated)
            if attributes:
                pattern.extend(
                    self._handle_pattern_multiple_properties(
                        attributes, _PatternLocation(prefix)
                    )
                )
            indicator = self._handle_object_indicator(misp_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(misp_object, *stix_objects)

    def _populate_objects_to_parse(self, misp_object: MISPObject | dict):
        self._objects_to_parse[misp_object['name']][misp_object['uuid']] = {
            'misp_object': misp_object, 'used': False
        }

    def _resolve_file_to_parse(self, file_object: dict, file_uuid: str):
        pe_uuid = self._fetch_included_reference_uuids(
            file_object.get('ObjectReference', []), 'pe'
        )
        pe_found = len(pe_uuid)
        if pe_found != 1:
            if pe_found == 0:
                self._pe_reference_warning(file_uuid)
            else:
                self._unclear_pe_references_warning(file_uuid, pe_uuid)
            observed_data = self._parse_file_object_observable(file_object)
            stix_objects = [observed_data]
            if self._fetch_ids_flag(file_object['Attribute']):
                pattern = self._parse_file_object_pattern(file_object)
                indicator = self._handle_object_indicator(file_object, pattern)
                self._parse_indicator_relationship(
                    indicator.id, observed_data.id, indicator.modified
                )
                stix_objects.append(indicator)
            self._handle_object_analyst_fields(file_object, *stix_objects)
            return
        pe_object = self._objects_to_parse['pe'].get(pe_uuid[0])
        to_ids, section_uuids = self._handle_pe_object_references(
            pe_object['misp_object']
        )
        file_args, observable = self._parse_file_observable_object(
            file_object
        )
        custom = extension_built = False
        try:
            extension_args, custom, room = (
                self._parse_pe_extensions_observable(
                    pe_object['misp_object'], section_uuids
                )
            )
            extensions = file_args.setdefault('extensions', {})
            extensions['windows-pebinary-ext'] = extension_args
            self._attach_nested_rooms(file_args, 'windows_pebinary_ext', room)
            extension_built = True
        except Exception as exception:
            self._object_error(pe_object['misp_object'], exception)
        if 'allow_custom' not in file_args and custom:
            file_args['allow_custom'] = custom
        self._handle_file_observable_objects(file_args, observable)
        observed_data = self._handle_object_observable(file_object, observable)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(file_object.attributes) or to_ids:
            pattern = self._parse_file_object_pattern(file_object)
            pattern.extend(
                self._parse_pe_extensions_pattern(
                    pe_object['misp_object'], section_uuids
                )
            )
            indicator = self._handle_object_indicator(file_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(file_object, *stix_objects)
        pe_object['used'] = True
        if extension_built:
            self._use_pe_sections(section_uuids)

    def _resolve_registry_key_to_parse(self, registry_key: dict):
        value_uuids = self._fetch_included_reference_uuids(
            registry_key.get('ObjectReference', []),
            'registry-key-value', ('contains',)
        )
        if not value_uuids:
            self._parse_registry_key_object_standalone(registry_key)
            return
        value_objects = [
            self._objects_to_parse['registry-key-value'][value_uuid]
            for value_uuid in value_uuids
        ]
        misp_values = [value['misp_object'] for value in value_objects]
        observed_data = self._parse_registry_key_with_values_observable(
            registry_key, misp_values
        )
        stix_objects = [observed_data]
        to_ids = self._fetch_ids_flag(registry_key['Attribute']) or any(
            self._fetch_ids_flag(value['Attribute']) for value in misp_values
        )
        if to_ids:
            pattern = self._parse_registry_key_with_values_pattern(
                registry_key, misp_values
            )
            indicator = self._handle_object_indicator(registry_key, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(registry_key, *stix_objects)
        for value_object in value_objects:
            value_object['used'] = True

    def _resolve_objects_to_parse(self):
        if self._objects_to_parse.get('file'):
            file_objects = self._objects_to_parse['file']
            for file_uuid, misp_object in file_objects.items():
                if misp_object['used']:
                    continue
                file_object = misp_object['misp_object']
                self._current_misp_object = file_object
                try:
                    self._resolve_file_to_parse(file_object, file_uuid)
                except Exception as exception:
                    self._object_error(file_object, exception)
                misp_object['used'] = True
        if self._objects_to_parse.get('pe'):
            for misp_object in self._objects_to_parse['pe'].values():
                if misp_object['used']:
                    continue
                pe_object = misp_object['misp_object']
                self._current_misp_object = pe_object
                try:
                    self._resolve_pe_to_parse(pe_object)
                except Exception as exception:
                    self._object_error(pe_object, exception)
                misp_object['used'] = True
        if self._objects_to_parse.get('pe-section'):
            for misp_object in self._objects_to_parse['pe-section'].values():
                if misp_object['used']:
                    continue
                self._parse_custom_object(misp_object['misp_object'])
        if self._objects_to_parse.get('registry-key'):
            registry_keys = self._objects_to_parse['registry-key']
            for misp_object in registry_keys.values():
                if misp_object['used']:
                    continue
                registry_key = misp_object['misp_object']
                self._current_misp_object = registry_key
                try:
                    self._resolve_registry_key_to_parse(registry_key)
                except Exception as exception:
                    self._object_error(registry_key, exception)
                misp_object['used'] = True
        if self._objects_to_parse.get('registry-key-value'):
            registry_values = self._objects_to_parse['registry-key-value']
            for misp_object in registry_values.values():
                if misp_object['used']:
                    continue
                registry_value = misp_object['misp_object']
                self._current_misp_object = registry_value
                try:
                    self._parse_registry_key_value_object(registry_value)
                except Exception as exception:
                    self._object_error(registry_value, exception)
                misp_object['used'] = True
        if self._objects_to_parse.get('annotation'):
            objects_to_parse = self._objects_to_parse['annotation']
            for misp_object in objects_to_parse.values():
                annotation_object = misp_object['misp_object']
                self._current_misp_object = annotation_object
                try:
                    custom = (
                        annotation_object.get('ObjectReference') is None or
                        not self._annotates(
                            annotation_object['ObjectReference']
                        )
                    )
                    if custom:
                        self._parse_custom_object(annotation_object)
                    else:
                        self._parse_annotation_object(annotation_object)
                except Exception as exception:
                    self._object_error(annotation_object, exception)

    def _resolve_pe_to_parse(self, pe_object: dict):
        to_ids, section_uuids = self._handle_pe_object_references(
            pe_object
        )
        extension_args, custom, room = self._parse_pe_extensions_observable(
            pe_object, section_uuids
        )
        file_args = {
            'id': self._parse_stix_object_id('object', 'file', pe_object),
            'extensions': {'windows-pebinary-ext': extension_args}
        }
        self._attach_nested_rooms(file_args, 'windows_pebinary_ext', room)
        # The file takes the first PE file name holding a value, as the PE
        # leftovers name and shape it: by folded relation, the last relation
        # folding to a name winning, one value as it is and more as a list
        names = {
            _fold_relation(relation): values[0] if len(values) == 1 else values
            for relation, values in self._extract_multiple_object_attributes(
                pe_object['Attribute']
            ).items()
        }
        for feature in ('original_filename', 'internal_filename'):
            if names.get(feature):
                file_args['name'] = names[feature]
                break
        else:
            file_args['name'] = ''
        if custom:
            file_args['allow_custom'] = custom
        observable = self._handle_file_observable_object(file_args)
        observed_data = self._handle_object_observable(pe_object, observable)
        stix_objects = [observed_data]
        if self._fetch_ids_flag(pe_object.attributes) or to_ids:
            pattern = self._parse_pe_extensions_pattern(
                pe_object, section_uuids
            )
            indicator = self._handle_object_indicator(pe_object, pattern)
            self._parse_indicator_relationship(
                indicator.id, observed_data.id, indicator.modified
            )
            stix_objects.append(indicator)
        self._handle_object_analyst_fields(pe_object, *stix_objects)
        self._use_pe_sections(section_uuids)

    def _use_pe_sections(self, section_uuids: list):
        # The sections a built pe carries: those of a pe the export fails to
        # build are left to go out as custom objects, as the pe does
        for section_uuid in section_uuids:
            self._objects_to_parse['pe-section'][section_uuid]['used'] = True

    ############################################################################
    #                        GALAXIES PARSING FUNCTIONS                        #
    ############################################################################

    def _define_source_name(self, value: str) -> str:
        id_mapping = self._mapping.external_id_to_source_name
        for prefix, source_name in id_mapping().items():
            if value.startswith(f'{prefix}-'):
                return source_name
        if '-' in value:
            return 'NIST Mobile Threat Catalogue'
        if value.isnumeric():
            return 'WASC'
        return 'mitre-attack'

    def _handle_attribute_galaxy_relationships(
            self, source_id: str, target_ids: list, timestamp: datetime):
        relationships = self._mapping.relationship_specs(
            source_id.split('--')[0]
        )
        if relationships is None:
            for target_id in target_ids:
                self._parse_galaxy_relationship(
                    source_id, target_id, 'related-to', timestamp
                )
        else:
            for target_id in target_ids:
                target_type = target_id.split('--')[0]
                self._parse_galaxy_relationship(
                    source_id, target_id,
                    relationships.get(target_type, 'related-to'), timestamp
                )
        self._handle_object_refs(target_ids)

    def _handle_external_references(self, values: list) -> list:
        references = []
        for value in values:
            external_id = {
                'source_name': self._define_source_name(value),
                'external_id': value
            }
            references.append(external_id)
        return references

    def _handle_object_refs(self, object_refs: list):
        for object_ref in object_refs:
            if object_ref not in self.object_refs:
                self.object_refs.append(object_ref)

    def _handle_undefined_attribute_galaxy(
            self, galaxy: MISPGalaxy | dict, object_args: dict):
        timestamp = object_args['modified']
        object_refs = self._parse_undefined_galaxy(galaxy, timestamp)
        self._handle_attribute_galaxy_relationships(
            object_args['id'], object_refs, timestamp
        )

    def _handle_undefined_event_galaxy(self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_undefined_galaxy(galaxy, self.event_timestamp)
        self._handle_object_refs(object_refs)

    def _handle_undefined_parent_galaxy(self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_undefined_galaxy(galaxy)
        self._handle_object_refs(object_refs)

    def _is_galaxy_parsed(self, object_refs: list, cluster: dict) -> bool:
        object_id = cluster['uuid']
        if object_id in self.unique_ids:
            object_refs.append(self.unique_ids[object_id])
            return True
        if self.use_cti_uuids:
            object_type = self._mapping.cluster_to_stix_object(cluster['type'])
            if object_type is None:
                return False
            try:
                catalog = self._cti_uuid_catalog
            except AttributeError:
                self._load_cti_uuid_catalog()
                catalog = self._cti_uuid_catalog
            stix_id = self._lookup_cti_uuid(
                catalog, cluster['value'], cluster.get('meta'), object_type
            )
            if stix_id is not None:
                object_refs.append(stix_id)
                self.unique_ids[object_id] = stix_id
                return True
        return False

    def _parse_acs_definition_fields(
            self, definition: dict, values: list | str, *fields: tuple):
        for index, key in enumerate(fields):
            if index != (len(fields) - 1):
                definition = definition.setdefault(key, {})
                continue
            definition[key] = (
                values[0] if isinstance(values, list) and
                self._mapping.acs_marking_meta_mapping(key) else values
            )

    def _parse_acs_definition_further_sharing(
            self, marking_definition: dict, values: list | str, *fields: tuple):
        if fields[0] in ('sharing_scope', 'rule_effect'):
            if 'further_sharing' not in marking_definition:
                marking_definition['further_sharing'] = [{}]
            marking_definition['further_sharing'][0][fields[-1]] = (
                values[0] if isinstance(values, list) and
                self._mapping.acs_marking_meta_mapping(fields[-1]) else values
            )
            return
        marking_definition['further_sharing'].append(
            {'rule_effect': fields[1], 'sharing_scope': values}
        )

    def _parse_acs_definition_with_multiple_access_privileges(
            self, meta: dict) -> dict:
        access_privileges = {
            access_privilege: {} for access_privilege in
            meta['access_privilege.privilege_action']
        }
        marking_definition = defaultdict(list)
        for feature, values in meta.items():
            field, *fields = feature.split('.')
            if field == 'access_privilege':
                access_privilege, *keys = fields
                if access_privilege == 'privilege_action':
                    continue
                self._parse_acs_definition_fields(
                    access_privileges[access_privilege], values, *keys
                )
                continue
            if field == 'further_sharing':
                self._parse_acs_definition_further_sharing(
                    marking_definition, values, *fields
                )
                continue
            if fields:
                self._parse_acs_definition_fields(
                    marking_definition.setdefault(field, {}), values, *fields
                )
                continue
            marking_definition[feature] = (
                values[0] if isinstance(values, list) and
                self._mapping.acs_marking_meta_mapping(feature) else values
            )
        marking_definition['access_privilege'] = [
            {'privilege_action': privilege_action, **access_privilege}
            for privilege_action, access_privilege in access_privileges.items()
        ]
        return marking_definition

    def _parse_acs_definition_with_single_access_privilege(
            self, meta: dict) -> dict:
        access_privilege = {}
        marking_definition = defaultdict(list)
        for feature, values in meta.items():
            field, *fields = feature.split('.')
            if field == 'further_sharing':
                self._parse_acs_definition_further_sharing(
                    marking_definition, values, *fields
                )
                continue
            if fields:
                current = (
                    access_privilege if field == 'access_privilege'
                    else marking_definition
                )
                self._parse_acs_definition_fields(
                    current, values, *feature.split('.')
                )
                continue
            marking_definition[feature] = (
                values[0] if isinstance(values, list) and
                self._mapping.acs_marking_meta_mapping(feature) else values
            )
        marking_definition['access_privilege'] = [access_privilege]
        return marking_definition

    def _parse_acs_definition_without_access_privilege(
            self, meta: dict) -> dict:
        marking_definition = {}
        for feature, values in meta.items():
            field, *fields = feature.split('.')
            if field == 'further_sharing':
                self._parse_acs_definition_further_sharing(
                    marking_definition, values, *fields
                )
                continue
            if fields:
                self._parse_acs_definition_fields(
                    marking_definition, values, *feature.split('.')
                )
                continue
            marking_definition[feature] = (
                values[0] if isinstance(values, list) and
                self._mapping.acs_marking_meta_mapping(feature) else values
            )
        return marking_definition

    def _parse_acs_marking_attribute_galaxy(
            self, galaxy: MISPGalaxy | dict, marking_args: dict):
        object_refs = self._parse_acs_marking_galaxy(galaxy)
        self._handle_object_refs(object_refs)
        marking_args['object_marking_refs'] = object_refs

    def _parse_acs_marking_event_galaxy(self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_acs_marking_galaxy(galaxy)
        self._handle_object_refs(object_refs)

    def _parse_acs_marking_galaxy(
            self, galaxy: MISPGalaxy | dict) -> list:
        object_refs = []
        for cluster in galaxy['GalaxyCluster']:
            if self._is_galaxy_parsed(object_refs, cluster):
                continue
            marking_id = f"marking-definition--{cluster['uuid']}"
            # The STIX version is no ACS field: the marking goes out in
            # the version of the export
            meta = {
                key: value for key, value in cluster.get('meta', {}).items()
                if key != 'spec_version'
            }
            marking_definition = {
                feature: values[0] if isinstance(values, list) else values
                for feature in ('created', 'modified')
                if (values := meta.pop(feature, None)) is not None
            }
            privilege_actions = meta.get('access_privilege.privilege_action')
            feature = (
                self._parse_acs_definition_without_access_privilege
                if privilege_actions is None else
                self._parse_acs_definition_with_multiple_access_privileges
                if isinstance(privilege_actions, list) and
                len(privilege_actions) > 1 else
                self._parse_acs_definition_with_single_access_privilege
            )
            marking_definition = self._create_acs_marking_definition(
                marking_id, marking_definition, feature(meta)
            )
            self._append_SDO_without_refs(marking_definition)
            object_refs.append(marking_id)
            self.unique_ids[cluster['uuid']] = marking_id
        return object_refs

    def _parse_acs_marking_parent_galaxy(self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_acs_marking_galaxy(galaxy)
        self._handle_object_refs(object_refs)

    def _parse_attack_pattern_attribute_galaxy(
            self, galaxy: MISPGalaxy | dict, attack_pattern_args: dict):
        timestamp = attack_pattern_args['modified']
        object_refs = self._parse_attack_pattern_galaxy(galaxy, timestamp)
        self._handle_attribute_galaxy_relationships(
            attack_pattern_args['id'], object_refs, timestamp
        )

    def _parse_attack_pattern_event_galaxy(
            self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_attack_pattern_galaxy(
            galaxy, self.event_timestamp
        )
        self._handle_object_refs(object_refs)

    def _parse_attack_pattern_galaxy(
            self, galaxy: MISPGalaxy | dict,
            timestamp: Optional[datetime] = None) -> list:
        object_refs = []
        for cluster in galaxy['GalaxyCluster']:
            if self._is_galaxy_parsed(object_refs, cluster):
                continue
            attack_pattern_id = f"attack-pattern--{cluster['uuid']}"
            attack_pattern_args = self._create_galaxy_args(
                cluster, galaxy, attack_pattern_id, timestamp
            )
            self._append_SDO_without_refs(
                self._create_attack_pattern(attack_pattern_args)
            )
            object_refs.append(attack_pattern_id)
            self.unique_ids[cluster['uuid']] = attack_pattern_id
        return object_refs

    def _parse_attack_pattern_parent_galaxy(
            self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_attack_pattern_galaxy(galaxy)
        self._handle_object_refs(object_refs)

    def _parse_campaign_attribute_galaxy(
            self, galaxy: MISPGalaxy | dict, campaign_args: dict):
        object_refs = self._parse_campaign_galaxy(galaxy)
        self._handle_attribute_galaxy_relationships(
            campaign_args['id'], object_refs, campaign_args['modified']
        )

    def _parse_campaign_event_galaxy(self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_campaign_galaxy(galaxy, self.event_timestamp)
        self._handle_object_refs(object_refs)

    def _parse_campaign_galaxy(
            self, galaxy: MISPGalaxy | dict,
            timestamp: Optional[datetime] = None) -> list:
        object_refs = []
        for cluster in galaxy['GalaxyCluster']:
            if self._is_galaxy_parsed(object_refs, cluster):
                continue
            campaign_id = f"campaign--{cluster['uuid']}"
            campaign_args = self._create_galaxy_args(
                cluster, galaxy, campaign_id, timestamp
            )
            campaign = self._create_campaign(campaign_args)
            self._append_SDO_without_refs(campaign)
            object_refs.append(campaign_id)
            self.unique_ids[cluster['uuid']] = campaign_id
        return object_refs

    def _parse_campaign_parent_galaxy(self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_campaign_galaxy(galaxy)
        self._handle_object_refs(object_refs)

    def _parse_course_of_action_attribute_galaxy(
            self, galaxy: MISPGalaxy | dict, course_of_action_args: dict):
        timestamp = course_of_action_args['modified']
        object_refs = self._parse_course_of_action_galaxy(galaxy, timestamp)
        self._handle_attribute_galaxy_relationships(
            course_of_action_args['id'], object_refs, timestamp
        )

    def _parse_course_of_action_event_galaxy(
            self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_course_of_action_galaxy(
            galaxy, self.event_timestamp
        )
        self._handle_object_refs(object_refs)

    def _parse_course_of_action_galaxy(
            self, galaxy: MISPGalaxy | dict,
            timestamp: Optional[datetime] = None) -> list:
        object_refs = []
        for cluster in galaxy['GalaxyCluster']:
            if self._is_galaxy_parsed(object_refs, cluster):
                continue
            course_of_action_id = f"course-of-action--{cluster['uuid']}"
            course_of_action_args = self._create_galaxy_args(
                cluster, galaxy, course_of_action_id, timestamp
            )
            course_of_action = self._create_course_of_action(
                course_of_action_args
            )
            self._append_SDO_without_refs(course_of_action)
            object_refs.append(course_of_action_id)
            self.unique_ids[cluster['uuid']] = course_of_action_id
        return object_refs

    def _parse_course_of_action_parent_galaxy(
            self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_course_of_action_galaxy(galaxy)
        self._handle_object_refs(object_refs)

    @staticmethod
    def _parse_datetime_meta_field(value: datetime | list | str) -> datetime:
        if isinstance(value, list):
            value = value[0]
        if isinstance(value, str):
            dt_value = parser.isoparse(value)
        return dt_value.astimezone(UTC)

    def _parse_external_id(self, external_id: str) -> dict:
        return {
            'source_name': self._define_source_name(external_id),
            'external_id': external_id
        }

    def _parse_external_references(
            self, meta_args: dict, values: list | str,
            feature: Optional[str] = '_parse_external_id'):
        if isinstance(values, list):
            meta_args['external_references'].extend(
                getattr(self, feature)(value) for value in values
            )
        else:
            meta_args['external_references'].append(
                getattr(self, feature)(values)
            )

    @staticmethod
    def _parse_external_url(url: str) -> dict:
        return {'source_name': 'url', 'url': url}

    def _parse_intrusion_set_attribute_galaxy(
            self, galaxy: MISPGalaxy | dict, intrusion_set_args: dict):
        timestamp = intrusion_set_args['modified']
        object_refs = self._parse_intrusion_set_galaxy(galaxy, timestamp)
        self._handle_attribute_galaxy_relationships(
            intrusion_set_args['id'], object_refs, timestamp
        )

    def _parse_intrusion_set_event_galaxy(
            self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_intrusion_set_galaxy(
            galaxy, self.event_timestamp
        )
        self._handle_object_refs(object_refs)

    def _parse_intrusion_set_galaxy(
            self, galaxy: MISPGalaxy | dict,
            timestamp: Optional[datetime] = None) -> list:
        object_refs = []
        for cluster in galaxy['GalaxyCluster']:
            if self._is_galaxy_parsed(object_refs, cluster):
                continue
            intrusion_set_id = f"intrusion-set--{cluster['uuid']}"
            intrusion_set_args = self._create_galaxy_args(
                cluster, galaxy, intrusion_set_id, timestamp
            )
            intrusion_set = self._create_intrusion_set(intrusion_set_args)
            self._append_SDO_without_refs(intrusion_set)
            object_refs.append(intrusion_set_id)
            self.unique_ids[cluster['uuid']] = intrusion_set_id
        return object_refs

    def _parse_intrusion_set_parent_galaxy(
            self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_intrusion_set_galaxy(galaxy)
        self._handle_object_refs(object_refs)

    @staticmethod
    def _parse_kill_chain(meta_args: dict, values: list):
        if not isinstance(values, list):
            values = [values]
        for value in values:
            name, *_, phase = value.split(':')
            meta_args['kill_chain_phases'].append(
                {'kill_chain_name': name, 'phase_name': phase}
            )

    def _parse_malware_attribute_galaxy(
            self, galaxy: MISPGalaxy | dict, malware_args: dict):
        timestamp = malware_args['modified']
        object_refs = self._parse_malware_galaxy(galaxy, timestamp)
        self._handle_attribute_galaxy_relationships(
            malware_args['id'], object_refs, timestamp
        )

    def _parse_malware_event_galaxy(self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_malware_galaxy(galaxy, self.event_timestamp)
        self._handle_object_refs(object_refs)

    def _parse_malware_galaxy(self, galaxy: MISPGalaxy | dict,
                              timestamp: Optional[datetime] = None) -> list:
        object_refs = []
        for cluster in galaxy['GalaxyCluster']:
            if self._is_galaxy_parsed(object_refs, cluster):
                continue
            malware_id = f"malware--{cluster['uuid']}"
            malware_args = self._create_galaxy_args(
                cluster, galaxy, malware_id, timestamp
            )
            malware = self._create_malware(malware_args)
            self._append_SDO_without_refs(malware)
            object_refs.append(malware_id)
            self.unique_ids[cluster['uuid']] = malware_id
        return object_refs

    def _parse_malware_is_family_field(
            self, meta_args: dict, is_family: list | bool | int | str):
        if isinstance(is_family, list):
            is_family = is_family[0]
        is_family = (
            is_family if isinstance(is_family, bool) else
            True if is_family in ('True', 'true', '1', 1) else False
        )
        if self._version == '2.0':
            # A STIX 2.0 Malware has no is_family property
            self._set_leftovers(meta_args, {'is_family': is_family})
            return
        meta_args['is_family'] = is_family

    def _parse_malware_parent_galaxy(self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_malware_galaxy(galaxy)
        self._handle_object_refs(object_refs)

    def _parse_malware_types(self, meta_args: dict, values: list | str):
        feature = 'malware_types' if self._version == '2.1' else 'labels'
        meta_args[feature] = values if isinstance(values, list) else [values]

    def _parse_meta_custom_fields(
            self, cluster_meta: dict, value: str) -> dict:
        meta_args = defaultdict(list)
        for key, values in cluster_meta.items():
            feature = self._mapping.external_references_fields(key)
            if feature is not None:
                self._parse_external_references(meta_args, values, feature)
            else:
                self._set_meta_value(meta_args, key, values, value)
        return meta_args

    def _parse_meta_fields(
            self, cluster_meta: dict, object_type: str, value: str) -> dict:
        meta_args = defaultdict(list)
        mapping = f"{object_type.replace('-', '_')}_meta_mapping"
        for key, values in cluster_meta.items():
            if key in _misp_time_fields:
                self._set_meta_seen_value(
                    meta_args, object_type, key, values, value
                )
                continue
            if key in _sdo_time_fields:
                meta_args[key] = self._parse_datetime_meta_field(values)
                continue
            if key in self._mapping.generic_meta_mapping(object_type):
                single = self._mapping.generic_meta_mapping(object_type)[key]
                if single and isinstance(values, list):
                    meta_args[key] = values[0]
                    continue
                meta_args[key] = values
                continue
            feature = self._mapping.external_references_fields(key)
            if feature is not None:
                self._parse_external_references(meta_args, values, feature)
                continue
            if (to_call := getattr(self._mapping, mapping)(key)) is not None:
                args = [meta_args, values]
                if 'synonyms' in to_call:
                    args.append(value)
                getattr(self, to_call)(*args)
            else:
                self._set_meta_value(meta_args, key, values, value)
        return meta_args

    def _parse_synonyms_21_meta_field(
            self, meta_args: dict, values: list, cluster_value: str):
        if not isinstance(values, list):
            values = [values]
        aliases = [value for value in values if value != cluster_value]
        if not aliases:
            return
        if self._version == '2.0':
            # A STIX 2.0 Malware or Tool has no aliases property
            self._set_leftovers(meta_args, {'synonyms': aliases})
            return
        meta_args['aliases'] = aliases

    @staticmethod
    def _parse_synonyms_meta_field(
        meta_args: dict, values: list, cluster_value: str):
        if not isinstance(values, list):
            values = [values]
        aliases = [value for value in values if value != cluster_value]
        if aliases:
            meta_args['aliases'] = aliases

    def _parse_sector_attribute_galaxy(
            self, galaxy: MISPGalaxy | dict, sector_args: dict):
        timestamp = sector_args['modified']
        object_refs = self._parse_sector_galaxy(galaxy, timestamp)
        self._handle_attribute_galaxy_relationships(
            sector_args['id'], object_refs, timestamp
        )

    def _parse_sector_event_galaxy(self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_sector_galaxy(galaxy, self.event_timestamp)
        self._handle_object_refs(object_refs)

    def _parse_sector_galaxy(self, galaxy: MISPGalaxy | dict,
                             timestamp: Optional[datetime] = None) -> list:
        object_refs = []
        for cluster in galaxy['GalaxyCluster']:
            if self._is_galaxy_parsed(object_refs, cluster):
                continue
            sector_args = self._create_sector_galaxy_args(
                cluster, galaxy, timestamp
            )
            sector = self._create_identity(sector_args)
            self._append_SDO_without_refs(sector)
            object_refs.append(sector.id)
            self.unique_ids[cluster['uuid']] = sector.id
        return object_refs

    def _parse_sector_parent_galaxy(
            self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_sector_galaxy(galaxy)
        self._handle_object_refs(object_refs)

    def _parse_threat_actor_attribute_galaxy(
            self, galaxy: MISPGalaxy | dict, threat_actor_args: dict):
        timestamp = threat_actor_args['modified']
        object_refs = self._parse_threat_actor_galaxy(galaxy, timestamp)
        self._handle_attribute_galaxy_relationships(
            threat_actor_args['id'], object_refs, timestamp
        )

    def _parse_threat_actor_event_galaxy(self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_threat_actor_galaxy(
            galaxy, self.event_timestamp
        )
        self._handle_object_refs(object_refs)

    def _parse_threat_actor_galaxy(
            self, galaxy: MISPGalaxy | dict,
            timestamp: Optional[datetime] = None) -> list:
        object_refs = []
        for cluster in galaxy['GalaxyCluster']:
            if self._is_galaxy_parsed(object_refs, cluster):
                continue
            threat_actor_id = f"threat-actor--{cluster['uuid']}"
            threat_actor_args = self._create_galaxy_args(
                cluster, galaxy, threat_actor_id, timestamp
            )
            threat_actor = self._create_threat_actor(threat_actor_args)
            self._append_SDO_without_refs(threat_actor)
            object_refs.append(threat_actor_id)
            self.unique_ids[cluster['uuid']] = threat_actor_id
        return object_refs

    def _parse_threat_actor_parent_galaxy(
            self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_threat_actor_galaxy(galaxy)
        self._handle_object_refs(object_refs)

    def _parse_threat_actor_types(self, meta_args: dict, values: list | str):
        feature = 'threat_actor_types' if self._version == '2.1' else 'labels'
        meta_args[feature] = values if isinstance(values, list) else [values]

    def _parse_tool_attribute_galaxy(
            self, galaxy: MISPGalaxy | dict, tool_args: dict):
        timestamp = tool_args['modified']
        object_refs = self._parse_tool_galaxy(galaxy, timestamp)
        self._handle_attribute_galaxy_relationships(
            tool_args['id'], object_refs, timestamp
        )

    def _parse_tool_event_galaxy(self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_tool_galaxy(galaxy, self.event_timestamp)
        self._handle_object_refs(object_refs)

    def _parse_tool_galaxy(self, galaxy: MISPGalaxy | dict,
                           timestamp: Optional[datetime] = None) -> list:
        object_refs = []
        for cluster in galaxy['GalaxyCluster']:
            if self._is_galaxy_parsed(object_refs, cluster):
                continue
            tool_id = f"tool--{cluster['uuid']}"
            tool_args = self._create_galaxy_args(
                cluster, galaxy, tool_id, timestamp
            )
            tool = self._create_tool(tool_args)
            self._append_SDO_without_refs(tool)
            object_refs.append(tool_id)
            self.unique_ids[cluster['uuid']] = tool_id
        return object_refs

    def _parse_tool_parent_galaxy(self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_tool_galaxy(galaxy)
        self._handle_object_refs(object_refs)

    def _parse_tool_types(self, meta_args: dict, values: list):
        feature = 'tool_types' if self._version == '2.1' else 'labels'
        meta_args[feature] = values if isinstance(values, list) else [values]

    def _parse_undefined_galaxy(self, galaxy: MISPGalaxy | dict,
                                timestamp: Optional[datetime] = None) -> list:
        object_refs = []
        custom_type = self._custom_object_type('galaxy-cluster')
        for cluster in galaxy['GalaxyCluster']:
            if self._is_galaxy_parsed(object_refs, cluster):
                continue
            custom_id = f"{custom_type}--{cluster['uuid']}"
            custom_args = {
                'id': custom_id,
                'labels': self._create_galaxy_labels(galaxy, cluster),
                **self._create_custom_galaxy_args(
                    cluster, galaxy['name'], galaxy['description']
                ),
                'interoperability': True
            }
            cluster_timestamp = timestamp
            if cluster_timestamp is None and cluster.get('timestamp'):
                cluster_timestamp = self._datetime_from_timestamp(
                    cluster['timestamp']
                )
            if cluster_timestamp is not None:
                custom_args['created'] = cluster_timestamp
                custom_args['modified'] = cluster_timestamp
            custom_galaxy = self._create_custom_galaxy(custom_args)
            self._append_SDO_without_refs(custom_galaxy)
            object_refs.append(custom_id)
            self.unique_ids[cluster['uuid']] = custom_id
        return object_refs

    def _parse_vulnerability_attribute_galaxy(
            self, galaxy: MISPGalaxy | dict, vulnerability_args: dict):
        timestamp = vulnerability_args['modified']
        object_refs = self._parse_vulnerability_galaxy(galaxy, timestamp)
        self._handle_attribute_galaxy_relationships(
            vulnerability_args['id'], object_refs, timestamp
        )

    def _parse_vulnerability_event_galaxy(
            self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_vulnerability_galaxy(
            galaxy, self.event_timestamp
        )
        self._handle_object_refs(object_refs)

    def _parse_vulnerability_galaxy(
            self, galaxy: MISPGalaxy | dict,
            timestamp: Optional[datetime] = None) -> list:
        object_refs = []
        for cluster in galaxy['GalaxyCluster']:
            if self._is_galaxy_parsed(object_refs, cluster):
                continue
            vulnerability_id = f"vulnerability--{cluster['uuid']}"
            vulnerability_args = self._create_galaxy_args(
                cluster, galaxy, vulnerability_id, timestamp
            )
            vulnerability = self._create_vulnerability(vulnerability_args)
            self._append_SDO_without_refs(vulnerability)
            object_refs.append(vulnerability_id)
            self.unique_ids[cluster['uuid']] = vulnerability_id
        return object_refs

    def _parse_vulnerability_parent_galaxy(
            self, galaxy: MISPGalaxy | dict):
        object_refs = self._parse_vulnerability_galaxy(galaxy)
        self._handle_object_refs(object_refs)

    ############################################################################
    #                  STIX OBJECTS CREATION HELPER FUNCTIONS                  #
    ############################################################################

    def _create_attachment_args(self, value: str, data: str) -> dict:
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        attachment_args = {'payload_bin': data}
        self._set_fixed_value(attachment_args, 'filename', value)
        return attachment_args

    def _create_galaxy_args(
            self, cluster: MISPGalaxyCluster | dict, galaxy: MISPGalaxy | dict,
            object_id: str, timestamp: Optional[datetime] = None) -> dict:
        object_type = object_id.split('--')[0]
        value = cluster['value']
        if cluster['type'].startswith('mitre-') and ' - ' in value:
            value = value.split(' - ')[0].strip()
        galaxy_args = {
            'id': object_id, 'type': object_type, 'name': value,
            'labels': self._create_galaxy_labels(galaxy, cluster),
            'interoperability': True
        }
        if cluster.get('description') is not None:
            galaxy_args['description'] = cluster['description']
        if cluster.get('meta'):
            mapping = f"{object_type.replace('-', '_')}_meta_mapping"
            meta_args = (
                self._parse_meta_fields(cluster['meta'], object_type, value)
                if hasattr(self._mapping, mapping) else
                self._parse_meta_custom_fields(cluster['meta'], value)
            )
            if object_type in _labelled_object_types and 'labels' in meta_args:
                galaxy_args['labels'].extend(meta_args.pop('labels'))
            galaxy_args.update(meta_args)
        if galaxy_args.get('created') is not None:
            if galaxy_args.get('modified') is None:
                galaxy_args['modified'] = galaxy_args['created']
            return galaxy_args
        if galaxy_args.get('modified') is not None:
            if galaxy_args.get('created') is None:
                galaxy_args['created'] = galaxy_args['modified']
            return galaxy_args
        if timestamp is None:
            if not cluster.get('timestamp'):
                return galaxy_args
            timestamp = self._datetime_from_timestamp(cluster.pop('timestamp'))
        galaxy_args.update({'created': timestamp, 'modified': timestamp})
        return galaxy_args

    @staticmethod
    def _create_galaxy_labels(
            galaxy: MISPGalaxy | dict, cluster: dict) -> list:
        labels = [
            f'misp:galaxy-name="{galaxy["name"]}"',
            f'misp:galaxy-type="{cluster["type"]}"'
        ]
        # Galaxy types are not unique in MISP: the uuid names the galaxy to
        # an instance that does not hold it. A hand-built galaxy may carry
        # none.
        if galaxy.get('uuid'):
            labels.append(f'misp:galaxy-uuid="{galaxy["uuid"]}"')
        if cluster.get('tag_name'):
            labels.append(cluster['tag_name'])
        return labels

    @staticmethod
    def _create_killchain(category: str) -> list:
        kill_chain = [
            {'kill_chain_name': 'misp-category', 'phase_name': category}
        ]
        return kill_chain

    @staticmethod
    def _create_labels(attribute: MISPAttribute | dict) -> list:
        return [
            f'misp:{feature}="{attribute[feature]}"'
            for feature in _label_fields if attribute.get(feature)
        ]

    @staticmethod
    def _create_object_labels(misp_object: MISPObject | dict) -> list:
        return [
            f'misp:name="{misp_object["name"].replace("|", "-")}"',
            f'misp:meta-category="{misp_object["meta-category"]}"'
        ]

    def _create_sector_galaxy_args(
            self, cluster: MISPGalaxyCluster | dict,
            galaxy: MISPGalaxy | dict, timestamp: datetime | None) -> dict:
        sector_args = {
            'id': f"identity--{cluster['uuid']}", 'type': 'identity',
            'name': cluster['value'], 'identity_class': 'class',
            'labels': self._create_galaxy_labels(galaxy, cluster),
            'description': cluster.get('description') or galaxy['description'],
            'interoperability': True
        }
        if timestamp is None:
            if not cluster.get('timestamp'):
                return sector_args
            timestamp = self._datetime_from_timestamp(cluster['timestamp'])
        sector_args.update({'created': timestamp, 'modified': timestamp})
        return sector_args

    def _handle_identity(self, identity_id: str, name: str):
        identity_args = {
            'id': identity_id, 'name': name, 'identity_class': 'organization'
        }
        identity = self._create_identity(identity_args)
        self.stix_objects.insert(self.__index, identity)
        self.__index += 1
        self.unique_ids[identity_id] = identity_id

    def _parse_contact_information(self, attributes: dict, name: str) -> list:
        contact_information = []
        for key in getattr(self._mapping, f"{name}_contact_info_fields")():
            if attributes.get(key):
                contact_information.append(
                    f"{key}: {'; '.join(attributes.pop(key))}"
                )
        return contact_information

    def _parse_identity_args(
            self, misp_object: MISPObject | dict,
            identity_class: str) -> dict:
        identity_id = self._parse_stix_object_id(
            'object', 'identity', misp_object
        )
        timestamp = self._parse_timestamp_value(misp_object)
        identity_args = {
            'id': identity_id, 'created': timestamp, 'modified': timestamp,
            'identity_class': identity_class, **self.shared_args,
            'labels': self._create_object_labels(misp_object)
        }
        markings = self._handle_object_tags_and_galaxies(
            misp_object, identity_args
        )
        if markings:
            self._handle_markings(identity_args, markings)
        return identity_args

    ############################################################################
    #                   OBSERVABLE OBJECT PARSING FUNCTIONS.                   #
    ############################################################################

    def _parse_account_args(self, attributes: list, name: str) -> dict:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(attributes),
            getattr(self._mapping, f"{name}_single_fields")()
        )
        account_args = {'account_type': name.split('_')[0]}
        mapping = getattr(self._mapping, f"{name}_object_mapping")
        for key, feature in mapping().items():
            if attributes.get(key):
                account_args[feature] = attributes.pop(key)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties(
                account_args, attributes
            )
        return account_args

    def _parse_account_with_attachment_args(
            self, object_attributes: list, name: str):
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_data(
                object_attributes,
                with_data=getattr(self._mapping, f"{name}_data_fields")()
            ),
            getattr(self._mapping, f"{name}_single_fields")()
        )
        account_args = {'account_type': name.split('_')[0]}
        mapping = getattr(self._mapping, f"{name}_object_mapping")
        for key, feature in mapping().items():
            if attributes.get(key):
                account_args[feature] = attributes.pop(key)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties_with_data(
                account_args, attributes, name
            )
        return account_args

    def _parse_android_app_args(self, attributes: list) -> dict:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(attributes),
            self._mapping.android_app_single_fields()
        )
        mapping = self._mapping.android_app_object_mapping
        software_args = {
            feature: attributes.pop(key)
            for key, feature in mapping().items()
            if key in attributes
        }
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties(
                software_args, attributes
            )
        return software_args

    def _parse_AS_args(self, misp_object: MISPObject | dict) -> dict:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(misp_object['Attribute']),
            self._mapping.as_single_fields()
        )
        # An autonomous system is built around its number: with none left
        # by pymisp validation, or one the property would rewrite, the
        # object goes out whole as the custom object
        asn = attributes.pop('asn', None)
        if asn is None:
            self._required_fields_missing_warning('AutonomousSystem', 'asn')
            raise _UnbuildableRecordError('AutonomousSystem with no asn')
        record = self._object_record(misp_object)
        if not self._native_integer(asn, 'asn', record):
            raise _UnbuildableRecordError(f'Non canonical asn: {asn!r}')
        as_args = {'number': self._parse_AS_value(asn)}
        if attributes.get('description'):
            as_args['name'] = attributes.pop('description')
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties(as_args, attributes)
        return as_args

    def _parse_cpe_asset_args(self, attributes: list) -> dict:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(attributes),
            self._mapping.cpe_asset_single_fields()
        )
        mapping = self._mapping.cpe_asset_object_mapping
        software_args = {
            feature: attributes.pop(key)
            for key, feature in mapping().items()
            if key in attributes
        }
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties(
                software_args, attributes
            )
        return software_args

    def _parse_credential_args(self, attributes: list) -> dict:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(attributes),
            self._mapping.credential_single_fields()
        )
        mapping = self._mapping.credential_object_mapping
        credential_args = {
            feature: self._select_single_feature(attributes, key)
            for key, feature in mapping().items() if key in attributes
        }
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties(
                credential_args, attributes
            )
        return credential_args

    def _parse_artifact_args(self, attributes: dict) -> dict:
        artifact_args = defaultdict(dict)
        for hash_type in self._mapping.artifact_hash_types():
            if attributes.get(hash_type):
                artifact_args['hashes'][hash_type] = self._select_single_feature(
                    attributes, hash_type
                )
        if attributes.get('payload_bin'):
            payload = self._select_single_feature(attributes, 'payload_bin')
            if isinstance(payload, tuple):
                payload = payload[1]
            if not isinstance(payload, str):
                payload = b64encode(payload.getvalue()).decode()
            artifact_args['payload_bin'] = payload
        for key, feature in self._mapping.artifact_object_mapping().items():
            if attributes.get(key):
                artifact_args[feature] = self._select_single_feature(
                    attributes, key
                )
        return artifact_args

    def _parse_directory_args(
            self, attributes: dict, repeated: dict) -> dict:
        directory_args = {}
        for key, feature in self._mapping.directory_object_mapping().items():
            if attributes.get(key):
                directory_args[feature] = self._select_single_feature(
                    attributes, key
                )
        for key, feature in self._mapping.file_time_fields().items():
            if attributes.get(key):
                directory_args[feature] = self._datetime_from_str(
                    self._select_single_feature(attributes, key)
                )
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties(
                directory_args, attributes
            )
        return directory_args

    def _parse_domain_args(self, attributes: dict, repeated: dict) -> dict:
        domain_args = {}
        for feature in ('domain', 'hostname'):
            if attributes.get(feature):
                domain_args['value'] = self._select_single_feature(
                    attributes, feature
                )
                break
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_properties(domain_args, attributes)
        return domain_args

    def _parse_email_args(self, attributes: dict) -> dict:
        email_args = {
            feature: self._select_single_feature(attributes, key)
            for key, feature in self._mapping.email_observable_mapping().items()
            if key in attributes
        }
        has_header = any(
            key in attributes for key
            in self._mapping.email_header_fields().keys()
        )
        if has_header:
            email_args['additional_header_fields'] = {
                feature: self._select_single_feature(attributes, key)
                for key, feature in self._mapping.email_header_fields().items()
                if key in attributes
            }
        if attributes.get('send-date'):
            send_date = self._select_single_feature(attributes, 'send-date')
            if not isinstance(send_date, datetime):
                send_date = self._datetime_from_str(send_date)
            email_args['date'] = send_date
        if attributes:
            self._handle_observable_multiple_properties(email_args, attributes)
        return email_args

    def _parse_file_args(
            self, attributes: dict, repeated: dict, misp_object: dict) -> dict:
        non_canonical = self._pop_non_canonical_integers(
            attributes, ('size-in-bytes',), misp_object
        )
        file_args = defaultdict(dict)
        for attribute_type in self._mapping.file_hash_main_types():
            value = attributes.get(attribute_type)
            if value is None:
                continue
            hash_type = self._define_hash_type(attribute_type)
            if self._check_hash_value(hash_type, value):
                file_args['hashes'][hash_type] = attributes.pop(attribute_type)
            else:
                self._invalid_object_hash_value_error(hash_type, misp_object)
        for attribute_type in self._mapping.file_hash_types():
            hash_type = self._define_hash_type(attribute_type)
            value = attributes.get(attribute_type)
            if value is None or hash_type in file_args['hashes']:
                continue
            if self._check_hash_value(hash_type, value):
                file_args['hashes'][hash_type] = attributes.pop(attribute_type)
            else:
                self._invalid_object_hash_value_error(hash_type, misp_object)
        for key, feature in self._mapping.file_object_mapping().items():
            if attributes.get(key):
                value = self._select_single_feature(attributes, key)
                file_args[feature] = value
        for key, feature in self._mapping.file_time_fields().items():
            if attributes.get(key):
                file_args[feature] = self._datetime_from_str(
                    self._select_single_feature(attributes, key)
                )
        self._restore_non_canonical_numbers(attributes, non_canonical)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties_with_data(
                file_args, attributes, 'file'
            )
        return file_args

    def _parse_hashlookup_args(
            self, attributes: dict, repeated: dict,
            misp_object: MISPObject | dict) -> dict:
        non_canonical = self._pop_non_canonical_integers(
            attributes, ('FileSize',), misp_object
        )
        file_args = defaultdict(dict)
        if attributes.get('FileName'):
            file_args['name'] = self._select_single_feature(
                attributes, 'FileName'
            )
        if attributes.get('FileSize'):
            file_args['size'] = int(
                self._select_single_feature(attributes, 'FileSize')
            )
        for hash_type in self._mapping.hashlookup_hash_types():
            if attributes.get(hash_type):
                file_args['hashes'][hash_type] = self._select_single_feature(
                    attributes, hash_type
                )
        self._restore_non_canonical_numbers(attributes, non_canonical)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_properties(file_args, attributes)
        return file_args

    def _parse_http_request_args(
            self, attributes: dict, repeated: dict) -> dict:
        args = {'protocols': ['tcp', 'http']}
        extension = defaultdict(dict)
        extension_mapping = self._mapping.http_request_object_mapping(
            'request_extension'
        )
        for key, feature in extension_mapping.items():
            if attributes.get(key) and feature not in extension:
                extension[feature] = attributes.pop(key)
        field = 'request_header'
        header_mapping = self._mapping.http_request_object_mapping(field)
        for key, feature in header_mapping.items():
            if attributes.get(key):
                extension[field][feature] = self._select_single_feature(
                    attributes, key
                )
        if extension:
            args.setdefault('extensions', {})['http-request-ext'] = extension
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties(args, attributes)
        return args

    def _parse_ip_port_args(
            self, attributes: dict, repeated: dict,
            protocols: dict[str, None],
            misp_object: MISPObject | dict) -> dict:
        non_canonical = self._pop_non_canonical_integers(
            attributes, ('src-port', 'dst-port'), misp_object
        )
        mapping = self._mapping.ip_port_object_mapping
        args = {
            feature: self._select_single_feature(attributes, key)
            for key, feature in mapping('features').items()
            if key in attributes
        }
        if 'protocol' in attributes:
            protocols[attributes.pop('protocol')] = None
        args['protocols'] = list(protocols) if protocols else ['tcp']
        for key, feature in mapping('timeline').items():
            if attributes.get(key):
                args[feature] = self._datetime_from_str(attributes.pop(key))
        self._restore_non_canonical_numbers(attributes, non_canonical)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties(args, attributes)
        return args

    def _parse_lnk_args(
            self, attributes: dict, repeated: dict, misp_object) -> dict:
        non_canonical = self._pop_non_canonical_integers(
            attributes, ('size-in-bytes',), misp_object
        )
        file_args = defaultdict(dict)
        if attributes.get('filename'):
            file_args['name'] = self._select_single_feature(
                attributes, 'filename')
        for attribute_type in self._mapping.lnk_hash_types():
            value = attributes.get(attribute_type)
            if value is None:
                continue
            hash_type = self._define_hash_type(attribute_type)
            if self._check_hash_value(hash_type, value):
                file_args['hashes'][hash_type] = attributes.pop(attribute_type)
            else:
                self._invalid_object_hash_value_error(hash_type, misp_object)
        for key, feature in self._mapping.lnk_object_mapping().items():
            if attributes.get(key):
                file_args[feature] = self._select_single_feature(
                    attributes, key
                )
        for key, feature in self._mapping.lnk_time_fields().items():
            if attributes.get(key):
                value = self._select_single_feature(attributes, key)
                file_args[feature] = self._datetime_from_str(value)
        self._restore_non_canonical_numbers(attributes, non_canonical)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties_with_data(
                file_args, attributes, 'lnk'
            )
        return file_args

    def _parse_malware_sample_additional_fields(
            self, data: BytesIO | str) -> dict:
        if not isinstance(data, str):
            data = b64encode(data.getvalue()).decode()
        return {
            'payload_bin': data,
            **self._mapping.malware_sample_additional_observable_values()
        }

    def _parse_malware_sample_args(
            self, value: str, data: BytesIO | str) -> dict:
        args = {}
        for separator in self.composite_separators:
            if separator in value:
                filename, md5 = value.split(separator)
                if not self._check_hash_value('MD5', md5):
                    raise InvalidHashValueError(
                        f'Invalid MD5 hash value: {md5}'
                    )
                args['hashes'] = {'MD5': md5}
                self._set_fixed_value(args, 'filename', filename)
                break
        else:
            self._composite_attribute_value_warning('malware-sample', value)
            self._set_fixed_value(args, 'filename', value)
        args.update(self._parse_malware_sample_additional_fields(data))
        return args

    def _parse_malware_sample_custom_args(
            self, value: str, data: BytesIO | str) -> dict:
        args = {}
        self._set_fixed_value(args, 'malware_sample', value)
        args.update(self._parse_malware_sample_additional_fields(data))
        return args

    def _parse_mutex_args(self, attributes: dict) -> dict:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(attributes)
        )
        mutex_args = {}
        if attributes.get('name'):
            mutex_args['name'] = attributes.pop('name')
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_properties(mutex_args, attributes)
        return mutex_args

    def _parse_netflow_args(
            self, attributes: dict, repeated: dict,
            misp_object: MISPObject | dict) -> dict:
        non_canonical = self._pop_non_canonical_integers(
            attributes, ('src-port', 'dst-port', 'byte-count', 'packet-count'),
            misp_object
        )
        args = self._parse_netflow_protocol(attributes)
        netflow_mapping = self._mapping.netflow_object_mapping('features')
        for key, feature in netflow_mapping.items():
            if attributes.get(key):
                args[feature] = attributes.pop(key)
        timeline_mapping = self._mapping.netflow_object_mapping('timeline')
        for key, feature in timeline_mapping.items():
            if attributes.get(key):
                args[feature] = self._datetime_from_str(attributes.pop(key))
        self._restore_non_canonical_numbers(attributes, non_canonical)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_properties(args, attributes)
        return args

    def _pop_netflow_non_canonical_AS(
            self, attributes: dict, misp_object: MISPObject | dict) -> dict:
        # An AS number is native only as the autonomous system an address
        # belongs to: with no address, it is a custom property either way
        return self._pop_non_canonical_integers(
            attributes,
            tuple(
                f'{ref_type}-as' for ref_type in ('src', 'dst')
                if attributes.get(f'ip-{ref_type}')
            ),
            misp_object
        )

    @staticmethod
    def _parse_netflow_protocol(attributes: dict) -> dict:
        # The ICMP extension requires a code the netflow template has no
        # relation for: the ICMP type is left to the custom properties, and
        # names no protocol the object's own one could merge into
        protocols: dict[str, None] = {}
        args = {}
        if attributes.get('tcp-flags'):
            args.setdefault('extensions', {})['tcp-ext'] = {
                'src_flags_hex': attributes.pop('tcp-flags')
            }
            protocols['tcp'] = None
        if attributes.get('protocol'):
            protocols[attributes.pop('protocol').lower()] = None
        args['protocols'] = list(protocols) or ['ip']
        return args

    def _parse_network_connection_args(
            self, attributes: dict, repeated: dict,
            misp_object: MISPObject | dict) -> dict:
        non_canonical = self._pop_non_canonical_integers(
            attributes, ('src-port', 'dst-port'), misp_object
        )
        mapping = self._mapping.network_connection_mapping
        network_traffic_args = {
            feature: attributes.pop(key)
            for key, feature in mapping('features').items()
            if key in attributes
        }
        protocols = [
            attributes.pop(key).lower()
            for key in mapping('protocols')
            if key in attributes
        ]
        if not protocols:
            protocols.append('tcp')
        network_traffic_args['protocols'] = protocols
        self._restore_non_canonical_numbers(attributes, non_canonical)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_properties(
                network_traffic_args, attributes
            )
        return network_traffic_args

    def _parse_network_socket_args(
            self, attributes: dict, repeated: dict,
            misp_object: MISPObject | dict) -> dict:
        non_canonical = self._pop_non_canonical_integers(
            attributes, ('src-port', 'dst-port'), misp_object
        )
        network_traffic_args = defaultdict(dict)
        socket_mapping = self._mapping.network_socket_mapping('features')
        for key, feature in socket_mapping.items():
            if attributes.get(key):
                network_traffic_args[feature] = attributes.pop(key)
        network_traffic_args['protocols'] = (
            [attributes.pop('protocol').lower()]
            if attributes.get('protocol') else ['tcp']
        )
        family_in_enum = (
            attributes.get('address-family')
            in self._mapping.address_family_enum_list()
        )
        if family_in_enum:
            socket_ext = {}
            extension_mapping = self._mapping.network_socket_mapping(
                'extension'
            )
            for key, field in extension_mapping.items():
                if attributes.get(key):
                    value = attributes.pop(key)
                    feature = key.replace('-', '_')
                    if value in getattr(self._mapping, f"{feature}_enum_list")():
                        socket_ext[field] = value
                    else:
                        self._set_leftovers(network_traffic_args, {key: value})
            if attributes.get('state'):
                for state in attributes.pop('state'):
                    if state in self._mapping.network_socket_state_fields():
                        socket_ext[f'is_{state}'] = True
                    else:
                        attributes['state'].append(state)
            network_traffic_args['extensions']['socket-ext'] = socket_ext
        self._restore_non_canonical_numbers(attributes, non_canonical)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties(
                network_traffic_args, attributes
            )
        return network_traffic_args

    def _parse_process_args(
            self, attributes: dict, level: str, non_canonical: dict,
            repeated: dict) -> dict:
        mapping = self._mapping.process_object_mapping
        process_args = {
            feature: attributes.pop(key)
            for key, feature in mapping(level).items()
            if key in attributes
        }
        # A non canonical parent or child pid goes on this process too: stix2
        # refuses a parent or child process holding a custom property only
        self._restore_non_canonical_numbers(attributes, non_canonical)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties(
                process_args, attributes
            )
        return process_args

    def _parse_registry_key_args(self, attributes: dict) -> dict:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(attributes)
        )
        registry_key_args = self._parse_regkey_key_values_observable(attributes)
        values_args = {
            feature: attributes.pop(key)
            for key, feature in self._mapping.registry_key_mapping().items()
            if key in attributes
        }
        if attributes.get('data'):
            values_args['data'] = attributes.pop('data')
        if values_args:
            registry_key_args['values'] = [values_args]
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_properties(registry_key_args, attributes)
        return registry_key_args

    def _parse_registry_key_value_args(self, attributes: list) -> tuple:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(attributes)
        )
        values_args = {
            feature: attributes.pop(key)
            for key, feature in self._mapping.registry_key_mapping().items()
            if key in attributes
        }
        if attributes.get('data'):
            values_args['data'] = attributes.pop('data')
        room = {}
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_properties(
                values_args, attributes, room=room
            )
        return values_args, room

    @staticmethod
    def _handle_registry_key_values_args(values_with_rooms: list) -> tuple:
        # `allow_custom` must sit on the registry key, not inside the values
        # dicts — the stix2 library re-splats each dict into a
        # WindowsRegistryValueType call that already passes `allow_custom`.
        # The rooms of the values come back by index, for the registry key
        # builder to attach
        registry_key_args = {}
        for value_args, _ in values_with_rooms:
            if value_args.pop('allow_custom', False):
                registry_key_args['allow_custom'] = True
        registry_key_args['values'] = [
            value_args for value_args, _ in values_with_rooms
        ]
        return registry_key_args, [room for _, room in values_with_rooms]

    def _parse_registry_key_with_values_args(
            self, registry_key: dict, value_objects: list) -> dict:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(registry_key['Attribute'])
        )
        registry_key_args = self._parse_regkey_key_values_observable(attributes)
        values_with_rooms = []
        for value_object in value_objects:
            with self._converting_nested_object(value_object):
                values_with_rooms.append(
                    self._parse_registry_key_value_args(
                        value_object['Attribute']
                    )
                )
        values_args, rooms = self._handle_registry_key_values_args(
            values_with_rooms
        )
        registry_key_args.update(values_args)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_properties(registry_key_args, attributes)
        self._attach_nested_rooms(registry_key_args, 'values', rooms)
        return registry_key_args

    def _parse_registry_key_value_pattern(
            self, attributes: list, index: int) -> list:
        values_prefix = f'windows-registry-key:values[{index}]'
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_indicator_object_attributes(attributes)
        )
        pattern = []
        if attributes.get('data'):
            data = self._sanitise_registry_key_value(
                attributes.pop('data').strip("'").strip('"')
            )
            pattern.append(f"{values_prefix}.data = '{data}'")
        attributes = {
            key: self._sanitise_registry_key_value(value)
            for key, value in attributes.items()
        }
        for key, feature in self._mapping.registry_key_mapping().items():
            if attributes.get(key):
                pattern.append(
                    f"{values_prefix}.{feature} = '{attributes.pop(key)}'"
                )
        self._restore_repeated_values(
            attributes, self._sanitise_further_registry_key_values(repeated)
        )
        if attributes:
            pattern.extend(
                self._handle_pattern_multiple_properties(
                    attributes, _PatternLocation(
                        'windows-registry-key', room_path=('values', index)
                    )
                )
            )
        return pattern

    def _parse_registry_key_value_object_pattern(
            self, misp_object: MISPObject | dict) -> list:
        return self._parse_registry_key_value_pattern(
            misp_object['Attribute'], 0
        )

    def _parse_registry_key_with_values_pattern(
            self, registry_key: dict, value_objects: list) -> list:
        prefix = 'windows-registry-key'
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_indicator_object_attributes(
                registry_key['Attribute']
            )
        )
        pattern = self._parse_regkey_key_values_pattern(attributes, prefix)
        for index, value_object in enumerate(value_objects):
            pattern.extend(
                self._parse_registry_key_value_pattern(
                    value_object['Attribute'], index
                )
            )
        attributes = {
            key: self._sanitise_registry_key_value(value)
            for key, value in attributes.items()
        }
        self._restore_repeated_values(
            attributes, self._sanitise_further_registry_key_values(repeated)
        )
        if attributes:
            pattern.extend(
                self._handle_pattern_multiple_properties(
                    attributes, _PatternLocation(prefix)
                )
            )
        return pattern

    def _parse_url_args(self, attributes: dict) -> dict:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(attributes)
        )
        url_args = {}
        if attributes.get('url'):
            url_args['value'] = attributes.pop('url')
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_properties(url_args, attributes)
        return url_args

    def _parse_user_account_args(self, misp_object: MISPObject | dict) -> dict:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes_with_data(
                misp_object['Attribute'],
                with_data=self._mapping.user_account_data_fields()
            ),
            self._mapping.user_account_single_fields()
        )
        non_canonical = self._pop_non_canonical_integers(
            attributes, ('group-id',), misp_object
        )
        mapping = self._mapping.user_account_object_mapping
        user_account_args = {
            feature: attributes.pop(key)
            for key, feature in mapping('features').items()
            if key in attributes
        }
        for key, feature in mapping('timeline').items():
            if attributes.get(key):
                timestamp = attributes.pop(key)
                if not isinstance(timestamp, datetime):
                    timestamp = self._datetime_from_str(timestamp)
                user_account_args[feature] = timestamp
        extension = {
            feature: attributes.pop(key)
            for key, feature in mapping('extension').items()
            if key in attributes
        }
        if extension:
            extensions = user_account_args.setdefault('extensions', {})
            extensions['unix-account-ext'] = extension
        self._restore_non_canonical_numbers(attributes, non_canonical)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_multiple_properties_with_data(
                user_account_args, attributes, 'user_account'
            )
        return user_account_args

    def _parse_x509_args(self, misp_object: MISPObject | dict) -> tuple:
        attributes, repeated = self._split_single_field_values(
            self._extract_multiple_object_attributes(misp_object['Attribute']),
            self._mapping.x509_single_fields()
        )
        non_canonical = self._pop_non_canonical_integers(
            attributes, ('pubkey-info-exponent',), misp_object
        )
        x509_args = defaultdict(dict)
        if attributes.get('self_signed'):
            x509_args['is_self_signed'] = attributes.pop('self_signed')
        for feature in self._mapping.x509_hash_fields():
            value = attributes.get(feature)
            if value is None:
                continue
            hash_type = self._define_hash_type(feature.split('-')[-1])
            if self._check_hash_value(hash_type, value):
                x509_args['hashes'][hash_type] = attributes.pop(feature)
            else:
                self._invalid_object_hash_value_error(hash_type, misp_object)
        x509_mapping = self._mapping.x509_object_mapping('features')
        for key, feature in x509_mapping.items():
            if attributes.get(key):
                x509_args[feature] = attributes.pop(key)
        timeline_mapping = self._mapping.x509_object_mapping('timeline')
        for key, feature in timeline_mapping.items():
            if attributes.get(key):
                timestamp = attributes.pop(key)
                if not isinstance(timestamp, datetime):
                    timestamp = self._datetime_from_str(timestamp)
                x509_args[feature] = timestamp
        extension = []
        extension_mapping = self._mapping.x509_object_mapping('extension')
        for key, feature in extension_mapping.items():
            if attributes.get(key):
                for value in attributes.pop(key):
                    extension.append(f"{feature}:{value}")
        if extension:
            name = ','.join(extension)
            x509_args['x509_v3_extensions']['subject_alternative_name'] = name
        self._restore_non_canonical_numbers(attributes, non_canonical)
        self._restore_repeated_values(attributes, repeated)
        if attributes:
            self._handle_observable_properties(x509_args, attributes)
        return x509_args, non_canonical

    ############################################################################
    #                       PATTERNS CREATION FUNCTIONS.                       #
    ############################################################################

    def _create_AS_pattern(self, number: str) -> str:
        return f"autonomous-system:number = '{self._parse_AS_value(number)}'"

    def _create_content_ref_filename_pattern(self, filename: str) -> str:
        path = self._misp_value_pattern_path(
            _PatternLocation('file', reference_step='content_ref'), 'filename'
        )
        return f"{path} = '{filename}'"

    @staticmethod
    def _create_content_ref_pattern(
            value: str, feature: str = 'payload_bin') -> str:
        return f"file:content_ref.{feature} = '{value}'"

    @staticmethod
    def _create_domain_pattern(domain: str) -> str:
        return f"domain-name:value = '{domain}'"

    @staticmethod
    def _create_domain_resolving_pattern(value: str) -> str:
        return f"domain-name:resolves_to_refs[*].value = '{value}'"

    def _create_filename_hash_pattern(
            self, hash_type: str, attribute_value: str, separator: str) -> str:
        filename, hash_value = attribute_value.split(separator)
        filename_pattern = self._create_filename_pattern(filename)
        hash_pattern = self._create_hash_pattern(hash_type, hash_value)
        return f"{filename_pattern} AND {hash_pattern}"

    @staticmethod
    def _create_filename_pattern(name: str) -> str:
        return f"file:name = '{name}'"

    def _create_hash_pattern(self, attribute_type: str, value: str,
                             prefix: Optional[str] = 'file:hashes') -> str:
        value = value.strip('"').strip("'").strip('\\')
        hash_type = self._mapping.hash_pattern_mapping(
            self._define_hash_type(attribute_type)
        )
        if not self._check_hash_value(hash_type, value):
            raise InvalidHashValueError(
                f'Invalid {hash_type} hash value: {value}'
            )
        return f"{prefix}.{self._quote_segment(hash_type)} = '{value}'"

    def _create_ip_pattern(self, ip_type: str, value: str) -> str:
        address_type = self._define_address_type(value)
        network_type = f"network-traffic:{ip_type}_ref.type = '{address_type}'"
        network_value = f"network-traffic:{ip_type}_ref.value = '{value}'"
        return f"{network_type} AND {network_value}"

    @staticmethod
    def _create_port_pattern(port: str, ip_type: str = 'dst') -> str:
        return f"network-traffic:{ip_type}_port = '{port}'"

    @staticmethod
    def _create_regkey_pattern(key: str) -> str:
        return f"windows-registry-key:key = '{key}'"

    def _handle_patterning_object_indicator(
            self, misp_object: MISPObject | dict, indicator_args: dict):
        indicator_id = self._parse_stix_object_id(
            'object', 'indicator', misp_object
        )
        indicator_args.update(
            {
                'id': indicator_id, 'type': 'indicator',
                'labels': self._create_object_labels(misp_object),
                'allow_custom': True, **self.shared_args,
                **self._handle_indicator_time_fields(misp_object),
                'kill_chain_phases': self._create_killchain(
                    misp_object['meta-category']
                )
            }
        )
        markings = self._handle_object_tags_and_galaxies(
            misp_object, indicator_args
        )
        if markings:
            self._handle_markings(indicator_args, markings)
        if misp_object.get('ObjectReference'):
            self._parse_object_relationships(
                misp_object['ObjectReference'], indicator_args
            )
        indicator = self._create_indicator(indicator_args)
        getattr(self, self._results_handling_method)(indicator)
        self._handle_object_analyst_fields(misp_object, indicator)

    ############################################################################
    #                      MISP VALUES WRITING FUNCTIONS                       #
    ############################################################################

    # The MISP values no STIX property maps on a standard object, and the
    # custom objects standing for the MISP records no STIX object maps, are
    # written as each version sets them out, through these hooks

    @abstractmethod
    def _allow_custom_references(self, args: dict, reference_ids: tuple):
        """Let a STIX object refer to the custom objects among its references.

        :param args: the arguments of the referring object
        :param reference_ids: the ids it refers to
        """

    @abstractmethod
    def _attach_nested_rooms(self, args: dict, name: str, rooms: dict | list):
        """Attach the MISP values of the parts nested in a STIX object to it.

        :param args: the arguments of the STIX object
        :param name: the nested structure the rooms stand for:
            `windows_pebinary_ext` or `values`
        :param rooms: the room of the predefined extension, holding the rooms
            of its sections, or the rooms of the list items, by index
        """

    @abstractmethod
    def _create_custom_attribute_args(
            self, attribute: MISPAttribute | dict) -> dict:
        """Give the content of the custom object standing for a MISP
        attribute.

        :param attribute: the MISP attribute
        :return: the arguments of the custom object besides its id,
            timestamps, labels and markings
        """

    @abstractmethod
    def _create_custom_galaxy_args(
            self, cluster: MISPGalaxyCluster | dict, galaxy_name: str,
            description: str) -> dict:
        """Give the content of the custom object standing for a galaxy
        cluster.

        :param cluster: the galaxy cluster
        :param galaxy_name: the name of its galaxy
        :param description: the description of its galaxy
        :return: the arguments of the custom object besides its id,
            timestamps and labels
        """

    @abstractmethod
    def _create_custom_object_args(
            self, misp_object: MISPObject | dict) -> dict:
        """Give the content of the custom object standing for a MISP object.

        :param misp_object: the MISP object
        :return: the arguments of the custom object besides its id,
            timestamps, labels, markings and references
        """

    @abstractmethod
    def _custom_object_type(self, kind: str) -> str:
        """Give the type of the custom object standing for a MISP record.

        :param kind: `attribute`, `object` or `galaxy-cluster`
        :return: the STIX object type
        """

    @abstractmethod
    def _is_misp_value_property(self, name: str, value: Any) -> bool:
        """Tell whether an argument of a STIX object holds MISP values only.

        :param name: the argument name
        :param value: the argument value
        :return: whether the argument carries nothing a STIX property maps
        """

    @abstractmethod
    def _misp_extension_ids(self, stix_object: _STIX_OBJECT_TYPING) -> list:
        """Name the MISP Extensions a STIX object entering the bundle uses.

        :param stix_object: the STIX object
        :return: the ids of the MISP Extension definitions it names, in the
            order it names them
        """

    @abstractmethod
    def _misp_value_pattern_path(
            self, location: _PatternLocation, name: str) -> str:
        """Give the object path an Indicator pattern compares a MISP value at.

        :param location: where the value sits on the observable
        :param name: the MISP relation of the value, or its fixed MISP field
            name: `filename`
        :return: the object path, from the STIX type on
        """

    @abstractmethod
    def _set_fixed_value(self, args: dict, name: str, value: Any):
        """Write a MISP value under its fixed MISP field name.

        :param args: the arguments of the STIX object
        :param name: `filename`, `url`, `malware_sample`, `attachment`,
            `opinion`, `author_ref` or `source`
        :param value: the value, shaped as written
        """

    @abstractmethod
    def _set_leftovers(
            self, args: dict, leftovers: dict, room: Optional[dict] = None):
        """Write the MISP values the standard mapping of an object part left
        over.

        :param args: the arguments of the STIX object, or of its part the
            values belong to: a predefined extension or a list item
        :param leftovers: the values by MISP relation, shaped as written
        :param room: the Nested Room of a part nested in a STIX object, which
            the builder of the object attaches
        """

    @abstractmethod
    def _set_meta_seen_value(
            self, meta_args: dict, object_type: str, key: str, values: Any,
            cluster_value: str):
        """Write a galaxy cluster meta `first_seen` or `last_seen`.

        :param meta_args: the arguments the cluster meta gives the STIX object
        :param object_type: the type of the STIX object the cluster becomes
        :param key: `first_seen` or `last_seen`
        :param values: the meta value
        :param cluster_value: the cluster value, which the warnings name
        """

    @abstractmethod
    def _set_meta_value(
            self, meta_args: dict, key: str, values: Any, cluster_value: str):
        """Write a galaxy cluster meta value no STIX property maps.

        :param meta_args: the arguments the cluster meta gives the STIX object
        :param key: the meta key as MISP spells it
        :param values: the meta value
        :param cluster_value: the cluster value, which the warnings name
        """

    @abstractmethod
    def _set_sighting_source(self, sighting_args: dict, source: str):
        """Write the source of a MISP sighting on its Sighting.

        :param sighting_args: the arguments of the Sighting
        :param source: the sighting source
        """

    ############################################################################
    #                            UTILITY FUNCTIONS.                            #
    ############################################################################

    @staticmethod
    def _check_hash_value(attribute_type, value):
        hash_type = attribute_type.upper()
        return not hasattr(Hash, hash_type) or check_hash(
            getattr(Hash, hash_type), value
        )

    @staticmethod
    def _clean_custom_properties(custom_args: dict):
        stix_labels = ListProperty(StringProperty)
        stix_labels.clean(custom_args['labels'], True)
        if custom_args.get('markings'):
            stix_markings = ListProperty(StringProperty)
            stix_markings.clean(custom_args['markings'])

    def _check_native_properties(self, args: dict, non_canonical: dict):
        # Once its non canonical numbers went with the MISP values, a record
        # left with nothing else goes out whole as the custom record,
        # whatever its type: stix2 refuses most of them
        native = any(
            key not in ('allow_custom', '_valid_refs')
            and not self._is_misp_value_property(key, value)
            for key, value in args.items()
        )
        if non_canonical and not native:
            raise _UnbuildableRecordError(
                'Record with no native property left'
            )

    @contextmanager
    def _converting_nested_object(self, misp_object: MISPObject | dict):
        # The values of a MISP object nested in the STIX object of another
        # are its own: the messages about them name it, and then the MISP
        # object holding it again
        holder = self._current_misp_object
        self._current_misp_object = misp_object
        try:
            yield
        finally:
            self._current_misp_object = holder

    @staticmethod
    def _define_address_type(address):
        if ':' in address:
            return 'ipv6-addr'
        return 'ipv4-addr'

    @staticmethod
    def _define_hash_type(hash_type: str) -> str:
        if '/' in hash_type:
            return f"SHA{hash_type.split('/')[1]}"
        return hash_type.replace('-', '').upper()

    @staticmethod
    def _extract_parent_process_attributes(attributes: dict) -> dict:
        parent_fields = tuple(
            key for key in attributes.keys() if key.startswith('parent-')
        )
        return {key: attributes.pop(key) for key in parent_fields}

    def _extract_parent_process_observable_attributes(
            self, attributes: dict, non_canonical: dict) -> dict:
        # stix2 refuses a parent process holding custom properties only: when
        # a non canonical parent pid leaves no relation a native parent
        # property holds, the parent relations stay with the process
        parent_attributes = self._extract_parent_process_attributes(attributes)
        native = self._mapping.process_object_mapping('parent')
        if 'parent-pid' in non_canonical and not any(
                key in native for key in parent_attributes):
            attributes.update(parent_attributes)
            return {}
        return parent_attributes

    def _fetch_domain_ip_object_case(self, attributes: list) -> str:
        any_domain = any(
            attribute['object_relation'] in ('domain', 'hostname')
            for attribute in attributes
        )
        if not any_domain:
            return 'exception'
        for attribute in attributes:
            custom = (
                attribute['object_relation'] not in
                self._mapping.domain_ip_standard_fields()
            )
            if custom:
                return 'custom'
        return 'standard'

    def _fetch_included_reference_uuids(
            self, references: list, name: str,
            relationship_types: tuple | None = None) -> list:
        uuids = []
        for reference in references:
            if self._is_reference_included(reference, name, relationship_types):
                referenced_uuid = reference['referenced_uuid']
                if referenced_uuid not in self._objects_to_parse[name]:
                    self._referenced_object_name_warning(name, referenced_uuid)
                    continue
                uuids.append(referenced_uuid)
        return uuids

    def _find_object_name(self, uuid: str) -> Optional[str]:
        for misp_object in self._misp_event['Object']:
            if misp_object['uuid'] == uuid:
                return misp_object['name']

    def _find_target_uuid(self, reference: str) -> Union[str, None]:
        for object_ref in self.object_refs:
            if reference in object_ref:
                return object_ref

    @staticmethod
    def _get_matching_email_display_name(
            display_names: list, address: str) -> Optional[int]:
        # Trying first to get a perfect match in case of a very standard first name last name case
        for index, name in enumerate(display_names):
            display_name = name.lower().split(' ')
            if all(value in address for value in display_name):
                return index
        # Trying to get a potential match otherwise
        values = re.sub('[_.@-]', ' ', address.lower()).split(' ')
        for index, name in enumerate(display_names):
            display_name = name.lower()
            if any(value in display_name for value in values):
                return index
            initials = ''.join(value[0] for value in display_name.split(' '))
            if len(initials) > 1 and initials in address:
                return index
        # If no match, then the remaining unmatched display names are just going to be exported as custom property

    @staticmethod
    def _get_vulnerability_references(vulnerability: str) -> dict:
        return {'source_name': 'cve', 'external_id': vulnerability}

    def _handle_analyst_time_fields(self, stix_object: _STIX_OBJECT_TYPING,
                                    misp_object: MISPNote | MISPOpinion):
        for feature in ('created', 'modified'):
            if misp_object.get(feature):
                yield feature, self._datetime_from_str(misp_object[feature])
                continue
            yield feature, stix_object[feature]

    def _handle_custom_data_field(
            self, values: list | str | tuple) -> Union[dict, list, str]:
        if isinstance(values, list):
            if len(values) > 1:
                return [
                    self._parse_custom_data_value(value) for value in values
                ]
            return self._parse_custom_data_value(values[0])
        return self._parse_custom_data_value(values)

    def _handle_custom_data_pattern(
            self, location: _PatternLocation, key: str,
            value: str | tuple) -> list:
        path = self._misp_value_pattern_path(location, key)
        if isinstance(value, tuple):
            value, data = value
            if not isinstance(data, str):
                data = b64encode(data.getvalue()).decode()
            return [f"{path}.data = '{data}'", f"{path}.value = '{value}'"]
        return [f"{path} = '{value}'"]

    def _handle_indicator_time_fields(
            self, data_layer: MISPAttribute | MISPObject | dict) -> dict:
        timestamp = self._parse_timestamp_value(data_layer)
        return dict.fromkeys(('created', 'modified', 'valid_from'), timestamp)

    def _handle_observable_time_fields(
            self, data_layer: MISPAttribute | MISPObject | dict) -> dict:
        timestamp = self._parse_timestamp_value(data_layer)
        time_fields = {'created': timestamp, 'modified': timestamp}
        for misp_field, stix_field in zip(_misp_time_fields, _observed_data_time_fields):
            time_fields[stix_field] = (
                self._datetime_from_str(data_layer[misp_field])
                if data_layer.get(misp_field) else timestamp
            )
        if time_fields['first_observed'] > time_fields['last_observed']:
            if data_layer.get('last_seen'):
                time_fields['first_observed'] = time_fields['last_observed']
            else:
                time_fields['last_observed'] = time_fields['first_observed']
        return time_fields

    def _handle_value_for_pattern(self, attribute_value: str) -> str:
        if not isinstance(attribute_value, str):
            return attribute_value
        return self._escape_pattern_value(attribute_value)

    def _native_integer(self, value: Any, relation: str, record: str) -> bool:
        """Whether a native STIX integer property holds a MISP value
        unchanged.

        stix2 reads an integer property with `int(value)`: `'007'`, `'+5'`,
        `'1_000'` or `'٣'` would go out as the number they denote, `'0x1f'`
        would be refused with the whole record. Only the decimal digits the
        property writes back go native - every STIX integer property is
        signed - any other value is warned of, for a custom property to
        carry verbatim.
        """
        if self._is_canonical_integer(value, signed=True):
            return True
        self._non_canonical_number_warning(
            relation, value, record, 'decimal integer'
        )
        return False

    def _native_float(self, value: Any, relation: str, record: str) -> bool:
        """Whether a native STIX float property holds a MISP value as the
        number it spells.

        stix2 reads a float property with `float(value)`: `'1_000'` or `'٣'`
        would go out as the number they denote, and a `nan` or an `inf` as
        a value no JSON holds, failing the serialisation of the whole
        bundle. Only a decimal literal of a finite number goes native, any
        other value is warned of, for a custom property to carry verbatim.
        """
        if self._is_canonical_float(value):
            return True
        self._non_canonical_number_warning(
            relation, value, record, 'decimal number'
        )
        return False

    def _native_port(
            self, attribute: MISPAttribute | dict, separator: str) -> bool:
        # A custom property on the observable is not read back: a port the
        # native property would rewrite takes the whole attribute custom
        port = attribute['value'].split(separator)[1]
        record = self._attribute_record(attribute)
        return self._native_integer(port, attribute['type'], record)

    @staticmethod
    def _parse_custom_data_value(
            value_to_parse: str | tuple) -> Union[dict, str]:
        if isinstance(value_to_parse, tuple):
            value, data = value_to_parse
            if not isinstance(data, str):
                data = b64encode(data.getvalue()).decode()
            return {'value': value, 'data': data}
        return value_to_parse

    def _parse_email_display_names(
            self, attributes: dict, feature: str) -> dict:
        display_feature = f'{feature}-display-name'
        display_names = {}
        if attributes.get(display_feature):
            for value in attributes[feature]:
                if isinstance(value, tuple):
                    value = value[0]
                index = self._get_matching_email_display_name(
                    attributes[display_feature], value
                )
                if index is not None:
                    display_names[value] = attributes[display_feature].pop(
                        index
                    )
                if not attributes[display_feature]:
                    del attributes[display_feature]
                    break
        return display_names

    def _parse_galaxy_relationship(
            self, source_id: str, target_id: str, relationship_type: str,
            timestamp: datetime):
        self.relationships.append(
            {
                'source_ref': source_id, 'target_ref': target_id,
                'relationship_type': relationship_type,
                'created': timestamp, 'modified': timestamp,
                'allow_custom': True, 'interoperability': True
            }
        )

    def _parse_indicator_relationship(
            self, source_id: str, target_id: str, timestamp: datetime):
        self.relationships.append(
            {
                'source_ref': source_id, 'target_ref': target_id,
                'relationship_type': 'based-on',
                'created': timestamp, 'modified': timestamp,
                'allow_custom': True, 'interoperability': True
            }
        )

    def _parse_object_relationship(self, reference: str, object_args: dict):
        referenced = reference['referenced_uuid']
        reference_to_parse = any(
            referenced in objects for objects
            in self._objects_to_parse.values()
        )
        if reference_to_parse:
            return
        relationship = {
            'source_ref': object_args['id'],
            'undefined_target_ref': referenced,
            'relationship_type': reference['relationship_type'],
            'allow_custom': True, 'interoperability': True
        }
        if reference.get('uuid'):
            relationship['id'] = f"relationship--{reference['uuid']}"
        if reference.get('timestamp'):
            reference_timestamp = self._datetime_from_timestamp(
                reference['timestamp']
            )
            relationship.update(
                {
                    'created': reference_timestamp,
                    'modified': reference_timestamp
                }
            )
        else:
            relationship.update(
                {
                    'created': object_args['modified'],
                    'modified': object_args['modified']
                }
            )
        self.relationships.append(relationship)

    def _parse_object_relationships(self, references: list, object_args: dict):
        mapping = self._mapping.known_relationships(object_args.get('type'))
        if mapping is None:
            for reference in references:
                self._parse_object_relationship(reference, object_args)
            return
        reference_fields = defaultdict(list)
        for reference in references:
            if (key := mapping.get(reference['relationship_type'])) is not None:
                field, multiple = key
                referenced = reference['referenced_uuid']
                object_type = self._find_object_name(referenced)
                if object_type is not None:
                    object_id = f'{object_type}--{referenced}'
                    if multiple:
                        reference_fields[field].append(object_id)
                        continue
                    reference_fields[field] = object_id
                    continue
            self._parse_object_relationship(reference, object_args)
        if reference_fields:
            object_args.update(reference_fields)

    def _parse_stix_object_id(self, feature: str, object_type: str,
                              misp_object: MISPObject | dict) -> str:
        return getattr(self, self._id_parsing_function[feature])(
            object_type, misp_object
        )

    def _parse_timestamp_value(
            self, misp_data_layer: _MISP_DATA_LAYER) -> datetime:
        if misp_data_layer.get('timestamp') is not None:
            return self._datetime_from_timestamp(misp_data_layer['timestamp'])
        return datetime.now(UTC)

    def _pop_non_canonical_floats(
            self, attributes: dict, relations: tuple,
            misp_object: MISPObject | dict) -> dict:
        return self._pop_non_canonical_numbers(
            attributes, relations, misp_object, self._native_float
        )

    def _pop_non_canonical_integers(
            self, attributes: dict, relations: tuple,
            misp_object: MISPObject | dict) -> dict:
        return self._pop_non_canonical_numbers(
            attributes, relations, misp_object, self._native_integer
        )

    def _pop_non_canonical_numbers(
            self, attributes: dict, relations: tuple,
            misp_object: MISPObject | dict, native: Callable) -> dict:
        """Take the values native STIX number properties would rewrite or
        refuse out of the relations those properties hold, warning of each.

        Once the native properties are mapped, the values taken go back with
        `_restore_non_canonical_numbers`, for the record to carry them
        verbatim with the relations no property maps.

        :param attributes: the values of the object, by relation - a single
            value or a list, each value possibly paired with its uuid
        :param relations: the relations native number properties hold
        :param misp_object: the MISP object the values belong to
        :param native: whether a value goes native, warning of it otherwise
            - `_native_integer` or `_native_float`
        :return: the non canonical values by relation, without their uuid
        """
        record = self._object_record(misp_object)
        non_canonical = {}
        for relation in relations:
            if relation not in attributes:
                continue
            values = attributes[relation]
            if not isinstance(values, list):
                value = values[0] if isinstance(values, tuple) else values
                if not native(value, relation, record):
                    del attributes[relation]
                    non_canonical[relation] = value
                continue
            canonical, others = [], []
            for entry in values:
                value = entry[0] if isinstance(entry, tuple) else entry
                if native(value, relation, record):
                    canonical.append(entry)
                else:
                    others.append(value)
            if others:
                non_canonical[relation] = others
                if canonical:
                    attributes[relation] = canonical
                else:
                    del attributes[relation]
        return non_canonical

    @staticmethod
    def _record_original_name(
            args: dict, name: str, original: str,
            prefix: str = _CUSTOM_PROPERTY_PREFIX,
            channel: str = _ORIGINAL_NAMES_PROPERTY):
        """Carry the MISP spelling of a name the fold changed.

        The channel lists the names the fold changed and nothing else: a
        name it does not list was written as MISP spelled it. Two keys
        folding to one name resolve last-value-wins, so the entry follows
        the key whose value the name ends up carrying.

        :param args: the STIX object arguments the name was set in, or the
            MISP property extension body
        :param name: the name as written on the wire
        :param original: the key as MISP spelled it
        :param prefix: what the wire name adds to the key - the custom
            property prefix, or nothing for a dictionary key or a name in the
            MISP property extension
        :param channel: the name of the channel in `args`
        """
        if name != f'{prefix}{original}':
            args.setdefault(channel, {})[name] = original
            return
        original_names = args.get(channel)
        if original_names is not None:
            original_names.pop(name, None)
            if not original_names:
                del args[channel]

    @staticmethod
    def _restore_non_canonical_numbers(attributes: dict, non_canonical: dict):
        """Give the values `_pop_non_canonical_numbers` took back to their
        relations, next to the values a repeated relation still holds once
        its native property took one, for the custom properties."""
        for relation, values in non_canonical.items():
            if relation in attributes:
                attributes[relation].extend(values)
            else:
                attributes[relation] = values

    @staticmethod
    def _restore_repeated_values(attributes: dict, repeated: dict):
        """Give the further values `_split_single_field_values` took back to
        their relations once the native properties are mapped, for the
        record to carry them as custom properties: after the first value
        when no native property took it."""
        for relation, values in repeated.items():
            if relation not in attributes:
                attributes[relation] = (
                    values[0] if len(values) == 1 else values
                )
            elif isinstance(attributes[relation], list):
                attributes[relation].extend(values)
            else:
                attributes[relation] = [attributes[relation], *values]

    @staticmethod
    def _sanitise_meta_field(key: str) -> str:
        return _DICTIONARY_KEY_FORBIDDEN_RE.sub('_', key)

    @staticmethod
    def _escape_pattern_value(value: str) -> str:
        return str(value).replace('\\', '\\\\').replace("'", "\\'")

    @staticmethod
    def _custom_property_name(relation: str) -> str:
        # The one seam every site builds a custom property name through
        # The fold itself lives with the object templates, which are its
        # inverse on the import side.
        return _custom_property_name(relation)

    @staticmethod
    def _quote_custom_property(relation: str) -> str:
        return MISPtoSTIX2Parser._quote_segment(
            MISPtoSTIX2Parser._custom_property_name(relation)
        )

    @staticmethod
    def _quote_segment(segment: str) -> str:
        if _KEYWORD_RE.match(segment):
            return segment
        return f"'{MISPtoSTIX2Parser._escape_pattern_value(segment)}'"

    @staticmethod
    def _render_room_path(room_path: tuple) -> str:
        # Each key of the path goes behind a dot, each list index in brackets
        return ''.join(
            f'[{step}]' if isinstance(step, int)
            else f'.{MISPtoSTIX2Parser._quote_segment(step)}'
            for step in room_path
        )

    def _sanitise_registry_key_value(self, value: str) -> str:
        sanitized = value.strip()
        if '%' in sanitized and '\\\\%' not in sanitized:
            if '\\%' in sanitized:
                sanitized = sanitized.replace('\\%', '\\\\%')
            else:
                sanitized = sanitized.replace('%', '\\\\%')
        return sanitized

    def _sanitise_further_registry_key_values(self, repeated: dict) -> dict:
        return {
            relation: [
                self._sanitise_registry_key_value(value)
                if isinstance(value, str) else value for value in values
            ]
            for relation, values in repeated.items()
        }
