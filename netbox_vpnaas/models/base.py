from django.db import models
from django.urls import reverse
from netbox.models import NetBoxModel

from ..choices import SecurityStatusChoices


class VPNaaSModel(NetBoxModel):
    """
    Common fields of every VPNaaS object (all four spec files): a unique name plus optional JSON, description and
    comments. Tags, custom fields, journaling and change logging come from NetBoxModel.
    """

    name = models.CharField(max_length=100, unique=True)
    optional = models.JSONField(
        blank=True,
        null=True,
        verbose_name='Optional JSON parameters',
    )
    description = models.CharField(max_length=200, blank=True)
    comments = models.TextField(blank=True)

    # URL name of the detail view, e.g. 'ikeproposal' -> plugins:netbox_vpnaas:ikeproposal
    url_name = None

    class Meta:
        abstract = True
        ordering = ('name',)

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse(f'plugins:netbox_vpnaas:{self.url_name}', args=[self.pk])


class Validator:
    """
    Collects field errors for Model.clean(). Hidden fields (Rule 1.3) must be empty; selected choice values must
    not be forbidden and must carry the flags the spec filters on.
    """

    def __init__(self):
        self.errors = {}

    def add(self, field, message):
        self.errors.setdefault(field, []).append(message)

    def require(self, field, value, message='This field is required.'):
        if value in (None, '', [], ()):
            self.add(field, message)

    def hidden(self, field, value, reason):
        """A hidden field must be null (empty). The edit forms clear it automatically; the API gets a 400."""
        if value not in (None, '', [], ()):
            self.add(field, f'Must be empty: this field is hidden because {reason}.')

    def choices(self, field, choice_set, values, *flags, flag_reason=''):
        if values in (None, ''):
            return
        if not isinstance(values, (list, tuple)):
            values = [values]
        seen = set()
        for value in values:
            item = choice_set.get(value)
            label = choice_set.label(value)
            if item is None:
                self.add(field, f'Unknown value {value!r}.')
                continue
            if item.status == SecurityStatusChoices.FORBIDDEN:
                self.add(field, f'{label} is forbidden.')
            missing = [f for f in flags if not item.has(f)]
            if missing:
                self.add(field, f'{label} is not allowed here{flag_reason}.')
            if value in seen:
                self.add(field, f'{label} is listed more than once.')
            seen.add(value)

    def max_items(self, field, values, count, reason):
        if values and len(values) > count:
            self.add(field, f'At most {count} value(s) allowed {reason}.')


def empty(value):
    return value in (None, '', [], ())


def deprecated_labels(pairs):
    """Labels of every selected value with security status 'deprecated'. `pairs`: (ChoiceSet, values)."""
    labels = []
    for choice_set, values in pairs:
        if values in (None, ''):
            continue
        if not isinstance(values, (list, tuple)):
            values = [values]
        for value in values:
            item = choice_set.get(value)
            if item and item.status == SecurityStatusChoices.DEPRECATED:
                labels.append(item.label)
    return labels


class M2MValuesMixin:
    """
    Lets clean() validate many-to-many fields with the values being saved. NetBox's API serializer passes them as
    `instance._m2m_values` before full_clean(); the edit forms do the same (forms.M2MValuesFormMixin).
    """

    def m2m_value(self, name):
        pending = getattr(self, '_m2m_values', None) or {}
        if name in pending:
            return list(pending[name] or [])
        if not self.pk:
            return []
        return list(getattr(self, name).all())


def names(objects):
    return ', '.join(sorted(str(obj) for obj in objects))
