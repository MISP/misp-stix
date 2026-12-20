"""A correction, its underlying observation and a dissenting review."""

from uuid import uuid5, NAMESPACE_URL

import pytest
from misp_stix_converter import MISPtoSTIX21Parser, InternalSTIX2toMISPParser
from stix2.parsing import parse


def uid(key):
    return str(uuid5(NAMESPACE_URL, 'https://evidence.example.org/test/' + key))


def metadata(key, parent_type, parent):
    return dict(
        uuid=uid(key),
        object_type=parent_type,
        object_uuid=uid(parent),
        created='2026-03-20 12:00:00',
        modified='2026-03-20 12:00:00',
        authors='Exercise team',
        distribution='0',
    )


def example(nested):
    org = dict(name='Exercise team', uuid=uid('org'))
    event = dict(
        uuid=uid('event'),
        info='Fictional bulletin',
        date='2026-03-20',
        timestamp='1774008000',
        distribution='0',
        published=False,
        Org=org,
        Orgc=org,
        Attribute=[],
        Object=[],
        Galaxy=[],
        Tag=[],
    )
    event['Attribute'].append(
        dict(
            type='url',
            category='Network activity',
            to_ids=False,
            uuid=uid('source'),
            timestamp=event['timestamp'],
            value='https://evidence.example.org/bulletin',
        )
    )
    previous = dict(
        **metadata('earlier', 'Event', 'event'),
        note='Two copies were reported.',
    )
    claim = dict(
        **metadata('claim', 'Event', 'event'),
        note='Both copies derive from one bulletin.',
    )
    event['Note'] = [previous, claim]
    event['Opinion'] = [
        dict(
            **metadata('event-opinion', 'Event', 'event'),
            opinion=75,
            comment='Event-level review',
        )
    ]
    event['Relationship'] = [
        dict(
            **metadata('event-link', 'Event', 'event'),
            relationship_type='references',
            related_object_type='Attribute',
            related_object_uuid=uid('source'),
        )
    ]
    target = claim if nested else event
    target.setdefault('Opinion', []).append(
        dict(
            **metadata('dissent', 'Note', 'claim'),
            opinion=15,
            comment='The second copy is incomplete.',
        )
    )
    target.setdefault('Relationship', []).extend(
        [
            dict(
                **metadata('citation', 'Note', 'claim'),
                relationship_type='supported-by',
                related_object_type='Attribute',
                related_object_uuid=uid('source'),
            ),
            dict(
                **metadata('revision', 'Note', 'claim'),
                relationship_type='supersedes',
                related_object_type='Note',
                related_object_uuid=uid('earlier'),
            ),
        ]
    )
    return event


@pytest.mark.parametrize('nested', [False, True])
@pytest.mark.parametrize('published', [False, True])
def test_review_round_trip(nested, published):
    raw = example(nested)
    if published:
        raw.update(published=True, publish_timestamp=raw['timestamp'])
    writer = MISPtoSTIX21Parser()
    writer.parse_misp_event(raw)
    bundle = parse(writer.bundle.serialize(), allow_custom=True)
    by_id = {obj.id: obj for obj in bundle.objects}
    claim = 'note--' + uid('claim')
    root = ('report--' if published else 'grouping--') + uid('event')
    assert by_id['opinion--' + uid('dissent')].object_refs == [claim]
    assert by_id['opinion--' + uid('event-opinion')].object_refs == [root]
    expected = {
        'event-link': ('Event', 'event', 'references', 'Attribute', 'source'),
        'citation': ('Note', 'claim', 'supported-by', 'Attribute', 'source'),
        'revision': ('Note', 'claim', 'supersedes', 'Note', 'earlier'),
    }
    reader = InternalSTIX2toMISPParser()
    reader.load_stix_bundle(bundle)
    reader.parse_stix_bundle()
    event = reader.misp_event
    assert {
        o.opinion: (o.object_type, o.object_uuid) for o in event.opinions
    } == {15: ('Note', uid('claim')), 75: ('Event', uid('event'))}
    links = {r.uuid: r for r in event.relationships}
    assert len(links) == 3
    for name, (
        source_type,
        source,
        verb,
        target_type,
        target,
    ) in expected.items():
        ref = 'relationship--' + uid(name)
        assert ref in by_id[root].object_refs
        assert by_id[ref].source_ref == (root if source == 'event' else claim)
        assert by_id[ref].target_ref == (
            'observed-data--' if target == 'source' else 'note--'
        ) + uid(target)
        record = links[uid(name)]
        assert (record.object_type, record.object_uuid) == (
            source_type,
            uid(source),
        )
        assert (record.related_object_type, record.related_object_uuid) == (
            target_type,
            uid(target),
        )
        assert record.relationship_type == verb
        assert record.authors == 'Exercise team'
        assert record.created == record.modified
        assert record.created.isoformat() == '2026-03-20T12:00:00+00:00'
        assert int(record.distribution) == 0
    assert not reader.errors and not writer.errors


def test_withheld_target():
    raw = example(True)
    raw['Attribute'] = []
    writer = MISPtoSTIX21Parser()
    writer.parse_misp_event(raw)
    assert [
        r.relationship_type
        for r in writer.bundle.objects
        if r.type == 'relationship'
    ] == ['supersedes']
    assert uid('citation') in str(writer.warnings)
    assert uid('event-link') in str(writer.warnings)


@pytest.mark.parametrize('kind', ['Attribute', 'Object', 'EventReport'])
def test_flat_link_on_record_with_location_target(kind):
    from .test_events import get_event_with_geolocation_object

    event = example(False)
    location = get_event_with_geolocation_object()['Event']['Object'][0]
    event['Object'] = [location]
    event['EventReport'] = [
        dict(
            uuid=uid('report'),
            name='Review',
            content='Where was the bulletin seen?',
            timestamp=event['timestamp'],
        )
    ]
    parent = event[kind][0]
    parent['Note'] = [
        dict(
            uuid=uid('review'),
            object_type=kind,
            object_uuid=parent['uuid'],
            note='Location under review',
            distribution='0',
        )
    ]
    parent['Relationship'] = [
        dict(
            **metadata('review-link', 'Note', 'review'),
            relationship_type='cites',
            related_object_type='Object',
            related_object_uuid=location['uuid'],
        )
    ]
    writer = MISPtoSTIX21Parser()
    writer.parse_misp_event({'Event': event})
    bundle = writer.bundle
    links = {
        obj.id: obj for obj in bundle.objects if obj.type == 'relationship'
    }
    link = links['relationship--' + uid('review-link')]
    assert link.source_ref == 'note--' + uid('review')
    assert link.target_ref == 'location--' + location['uuid']

    reader = InternalSTIX2toMISPParser()
    reader.load_stix_bundle(bundle)
    reader.parse_stix_bundle()
    restored = reader.misp_event[kind][0]
    (record,) = restored.relationships
    assert (record.object_type, record.object_uuid) == ('Note', uid('review'))
    assert record.related_object_uuid == location['uuid']
