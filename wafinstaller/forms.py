from django import forms
from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.models import User
from django.core.validators import RegexValidator

from wafinstaller.models import IpList, ReportSchedule
from django.contrib.auth.forms import PasswordChangeForm, SetPasswordForm, UserCreationForm

class AdminLogin(AuthenticationForm):
    username = forms.CharField(
        widget=forms.TextInput(attrs={
            'class': 'form-control mb-0', 'placeholder': 'Enter your username'
        }),
        label='Username'
    )
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={
            'class': 'form-control mb-0', 'placeholder': 'Enter your password'
        }),
        label='Password'
    )

class AdminProfileForm(forms.ModelForm):
    class Meta:
        model = User
        fields = ['username', 'first_name', 'email']
        widgets = {
            'username': forms.TextInput(attrs={'class': 'form-control'}),
            'first_name': forms.TextInput(attrs={'class': 'form-control'}),
            'email': forms.EmailInput(attrs={'class': 'form-control'}),
        }


class AdminPasswordForm(PasswordChangeForm):
    def __init__(self, *args, **kwargs):
        super(AdminPasswordForm, self).__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs['class'] = 'form-control'




# -------------------------
# Users management
# -------------------------

class _BootstrapFormMixin:
    """Apply bootstrap classes to every widget."""

    def _apply_bootstrap(self):
        for field in self.fields.values():
            if isinstance(field.widget, forms.CheckboxInput):
                field.widget.attrs["class"] = "form-check-input"
            else:
                field.widget.attrs["class"] = "form-control"


class UserCreateForm(_BootstrapFormMixin, UserCreationForm):
    class Meta:
        model = User
        fields = ["username", "first_name", "last_name", "email", "is_active"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["email"].required = True
        self.fields["is_active"].initial = True
        self._apply_bootstrap()


class UserEditForm(_BootstrapFormMixin, forms.ModelForm):
    class Meta:
        model = User
        fields = ["username", "first_name", "last_name", "email", "is_active"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["email"].required = True
        self._apply_bootstrap()


class UserSetPasswordForm(_BootstrapFormMixin, SetPasswordForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._apply_bootstrap()


# -------------------------
# Syslog
# -------------------------

class SyslogConfigForm(_BootstrapFormMixin, forms.Form):
    enabled = forms.BooleanField(required=False, label="Enable syslog forwarding")
    host = forms.CharField(required=False, max_length=255, label="Syslog server",
                           help_text="Hostname or IP address of the syslog / SIEM server.")
    port = forms.IntegerField(min_value=1, max_value=65535, initial=514, label="Port")
    protocol = forms.ChoiceField(choices=[("udp", "UDP"), ("tcp", "TCP")], label="Protocol")
    facility = forms.ChoiceField(label="Facility")
    format = forms.ChoiceField(choices=[("rfc5424", "RFC 5424"), ("rfc3164", "RFC 3164 (BSD)")],
                               label="Message format")
    app_name = forms.CharField(max_length=48, initial="wafcontrol", label="App name / tag",
                               validators=[RegexValidator(r"^[A-Za-z0-9._-]+$",
                                                          "Use letters, digits, '.', '_' or '-'.")])
    send_attacks = forms.BooleanField(required=False, label="Send WAF attacks")
    send_audit = forms.BooleanField(required=False, label="Send user actions (audit log)")

    def __init__(self, *args, **kwargs):
        from wafinstaller.helper.syslog import FACILITIES
        super().__init__(*args, **kwargs)
        self.fields["facility"].choices = [(f, f) for f in FACILITIES]
        self._apply_bootstrap()

    def clean(self):
        data = super().clean()
        if data.get("enabled") and not (data.get("host") or "").strip():
            self.add_error("host", "Required when syslog is enabled.")
        data["host"] = (data.get("host") or "").strip()
        return data


# -------------------------
# IP lists
# -------------------------

class IpListForm(_BootstrapFormMixin, forms.ModelForm):
    class Meta:
        model = IpList
        fields = ["name", "kind", "action", "description", "countries", "entries", "source_url"]
        widgets = {
            "entries": forms.Textarea(attrs={
                "rows": 10, "spellcheck": "false", "style": "font-family: monospace;",
                "placeholder": "192.168.1.10\n10.0.0.0/8      # office VPN\n2001:db8::/32",
            }),
        }
        labels = {"kind": "List type", "entries": "IP addresses / CIDR ranges",
                  "source_url": "Feed URL (optional)"}
        help_texts = {
            "name": "Used as the include file name. Lowercase letters, digits, '-' and '_'.",
        }

    name = forms.CharField(max_length=64, validators=[RegexValidator(
        r"^[a-z0-9][a-z0-9_-]{0,63}$", "Use lowercase letters, digits, '-' or '_'.")])
    countries = forms.MultipleChoiceField(required=False, widget=forms.CheckboxSelectMultiple)

    def __init__(self, *args, country_names=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.notes = []  # shown after a successful save
        names = country_names or {}
        self.fields["countries"].choices = sorted(names.items(), key=lambda kv: kv[1])
        self.geo_available = bool(names)
        if self.instance.pk:
            self.initial["countries"] = self.instance.country_list
            # Name and type define the files server configs include: keep them stable.
            for field in ("name", "kind"):
                self.fields[field].disabled = True
            self.fields["name"].help_text = "The name cannot be changed: server configs include this file."
        self._apply_bootstrap()
        self.fields["countries"].widget.attrs["class"] = "form-check-input"

    import_file = forms.FileField(
        required=False, label="Import from a file (optional)",
        help_text="A text file with one IP or CIDR per line (max 2 MB). Its entries are added to the list above.")

    MAX_IMPORT_BYTES = 2 * 1024 * 1024

    def clean_entries(self):
        from wafinstaller.helper.ip_lists import drop_covered, normalize_entries, parse_entries
        text = self.cleaned_data.get("entries", "")
        upload = self.files.get("import_file") if self.files else None
        if upload:
            if upload.size > self.MAX_IMPORT_BYTES:
                raise forms.ValidationError("The import file is larger than 2 MB.")
            try:
                imported = upload.read().decode("utf-8")
            except UnicodeDecodeError:
                raise forms.ValidationError("The import file must be a UTF-8 text file.")
            # Accept "ip ; comment" (common in public lists) as a comment too.
            imported = "\n".join(line.replace(";", "#", 1) for line in imported.splitlines())
            text = f"{text}\n{imported}" if text.strip() else imported
            self.notes.append(f"Imported {upload.name}.")
        entries, errors = parse_entries(text)
        if errors:
            raise forms.ValidationError(errors[:20] + ([f"... and {len(errors) - 20} more."] if len(errors) > 20 else []))
        entries, dropped = drop_covered(entries)
        if dropped:
            sample = ", ".join(f"{ip} (in {parent})" for ip, parent in dropped[:5])
            more = f" and {len(dropped) - 5} more" if len(dropped) > 5 else ""
            count = "1 entry" if len(dropped) == 1 else f"{len(dropped)} entries"
            self.notes.append(f"Removed {count} already covered by a wider range: {sample}{more}.")
        return normalize_entries(entries)

    def clean_source_url(self):
        from wafinstaller.helper.ip_feeds import IpFeed, IpFeedError
        url = (self.cleaned_data.get("source_url") or "").strip()
        if not url:
            return ""
        try:
            return IpFeed.validate_url(url)
        except IpFeedError as e:
            raise forms.ValidationError(str(e))

    @property
    def feed_changed(self):
        return "source_url" in self.changed_data and bool(self.cleaned_data.get("source_url"))

    def clean_countries(self):
        return ",".join(sorted(set(self.cleaned_data.get("countries") or [])))

    def clean(self):
        data = super().clean()
        if data.get("kind") == IpList.KIND_GEO:
            if not self.geo_available:
                raise forms.ValidationError("The GeoIP country index is not ready yet. Try again in a minute.")
            if not data.get("countries"):
                self.add_error("countries", "Select at least one country.")
            name = data.get("name") or ""
            # '-' and '_' map to the same nginx variable name.
            twin = IpList.objects.filter(kind=IpList.KIND_GEO, name=name.replace("-", "_")) \
                | IpList.objects.filter(kind=IpList.KIND_GEO, name=name.replace("_", "-"))
            if name and twin.exclude(pk=self.instance.pk).exclude(name=name).exists():
                self.add_error("name", "A geo list with the same name (differing only by '-'/'_') exists.")
            data["source_url"] = ""
        else:
            data["countries"] = ""
        return data


# -------------------------
# Mail sender and scheduled reports
# -------------------------

class MailSettingsForm(_BootstrapFormMixin, forms.Form):
    host = forms.CharField(required=False, max_length=255, label="SMTP server",
                           help_text="e.g. smtp.office365.com, smtp.gmail.com or your mail relay.")
    port = forms.IntegerField(min_value=1, max_value=65535, initial=587, label="Port")
    security = forms.ChoiceField(label="Encryption")
    username = forms.CharField(required=False, max_length=255, label="Username",
                               help_text="Leave empty if the server does not require authentication.")
    password = forms.CharField(required=False, max_length=512, label="Password",
                               widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password"}),
                               help_text="Stored encrypted. Leave empty to keep the current password.")
    clear_password = forms.BooleanField(required=False, label="Remove the stored password")
    from_email = forms.EmailField(required=False, label="Sender address (From)")
    from_name = forms.CharField(required=False, max_length=100, initial="OWASP WafControl", label="Sender name")
    test_to = forms.EmailField(required=False, label="Send a test email to")

    def __init__(self, *args, **kwargs):
        from wafinstaller.helper.mail import SECURITY_CHOICES
        super().__init__(*args, **kwargs)
        self.fields["security"].choices = SECURITY_CHOICES
        self._apply_bootstrap()

    def clean(self):
        data = super().clean()
        data["host"] = (data.get("host") or "").strip()
        data["from_name"] = " ".join((data.get("from_name") or "").split())
        if data["host"] and not data.get("from_email"):
            self.add_error("from_email", "Required when an SMTP server is set.")
        return data


def _timezone_choices():
    from zoneinfo import available_timezones
    return [(z, z) for z in sorted(available_timezones()) if "/" in z or z == "UTC"]


class ReportScheduleForm(_BootstrapFormMixin, forms.ModelForm):
    MAX_RECIPIENTS = 50

    timezone = forms.ChoiceField(label="Time zone")
    first_run = forms.DateTimeField(
        label="Send the first report at", required=False,
        input_formats=["%Y-%m-%dT%H:%M"],
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M"),
        help_text="In the time zone above. Each report covers the period that ends when it is sent.")

    class Meta:
        model = ReportSchedule
        fields = ["name", "recipients", "interval_value", "interval_unit", "timezone", "enabled"]
        labels = {"interval_value": "Send every", "interval_unit": "Unit", "enabled": "Enabled"}
        widgets = {"recipients": forms.Textarea(attrs={"rows": 3, "placeholder": "soc@example.com\nadmin@example.com"})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["timezone"].choices = _timezone_choices()
        self.fields["interval_value"].min_value = 1
        self.fields["interval_value"].widget.attrs["min"] = 1
        if self.instance.pk:
            self.fields["first_run"].label = "Next report at"
            self.fields["first_run"].help_text = "Change it to move the schedule; leave as is to keep it."
            self.initial.setdefault("first_run", self.instance.next_run.astimezone(self._zone())
                                    .replace(tzinfo=None, second=0, microsecond=0))
        else:
            self.fields["first_run"].required = True
        self._apply_bootstrap()

    def _zone(self):
        from wafinstaller.reports.period import zone
        return zone(self.data.get("timezone") if self.is_bound else self.instance.timezone)

    def clean_recipients(self):
        import re
        from django.core.validators import validate_email
        from django.core.exceptions import ValidationError
        items = [r for r in re.split(r"[\s,;]+", self.cleaned_data.get("recipients") or "") if r]
        if not items:
            raise forms.ValidationError("Enter at least one email address.")
        if len(items) > self.MAX_RECIPIENTS:
            raise forms.ValidationError(f"At most {self.MAX_RECIPIENTS} recipients.")
        bad = []
        for item in items:
            try:
                validate_email(item)
            except ValidationError:
                bad.append(item)
        if bad:
            raise forms.ValidationError("Invalid email address: " + ", ".join(bad[:5]))
        return "\n".join(dict.fromkeys(items))

    def clean_interval_value(self):
        value = self.cleaned_data["interval_value"]
        if not 1 <= value <= 1000:
            raise forms.ValidationError("Enter a number from 1 to 1000.")
        return value

    def clean(self):
        data = super().clean()
        first = data.get("first_run")
        if first is not None:
            # The entered wall-clock time is in the report's time zone.
            first = first.replace(tzinfo=None, second=0, microsecond=0)
            unchanged = (self.instance.pk and first == self.initial.get("first_run")
                         and not {"interval_value", "interval_unit", "timezone"} & set(self.changed_data))
            if not unchanged:
                data["next_run"] = first.replace(tzinfo=self._zone())
        return data

    def save(self, commit=True):
        obj = super().save(commit=False)
        if self.cleaned_data.get("next_run"):
            # A new time or interval re-anchors the schedule at that time.
            obj.start_at = obj.next_run = self.cleaned_data["next_run"]
        if commit:
            obj.save()
        return obj
