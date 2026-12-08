from django import forms
from django.contrib.auth import get_user_model
from django.contrib.auth.forms import PasswordResetForm, SetPasswordForm, UserCreationForm
from django.core.exceptions import ValidationError

from config.forms import AccessibleFormMixin

User = get_user_model()


class RegistrationForm(AccessibleFormMixin, UserCreationForm):
    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(attrs={
            'placeholder': 'you@example.com',
            'autocomplete': 'email',
            'inputmode': 'email',
        })
    )

    class Meta:
        model = User
        fields = ['username', 'email', 'password1', 'password2']

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['username'].widget.attrs.update({
            'placeholder': 'Choose a username',
            'autocomplete': 'username',
            'autocapitalize': 'none',
            'spellcheck': 'false',
        })
        self.fields['password1'].widget.attrs['autocomplete'] = 'new-password'
        self.fields['password1'].widget.attrs['placeholder'] = 'Create a strong password'
        self.fields['password2'].widget.attrs['autocomplete'] = 'new-password'
        self.fields['password2'].widget.attrs['placeholder'] = 'Re-enter password'

    def clean_username(self):
        username = (self.cleaned_data.get('username') or '').strip()
        if not username:
            raise forms.ValidationError('Enter a username.')
        return username

    def clean_email(self):
        return (self.cleaned_data.get('email') or '').strip().lower()

    def clean(self):
        cleaned = super().clean()
        username = cleaned.get('username')
        email = cleaned.get('email')
        duplicate = (
            (username and User.objects.filter(username__iexact=username).exists())
            or (email and User.objects.filter(email__iexact=email).exists())
        )
        if duplicate:
            # Report a single non-field error so registration cannot be used to
            # test whether a specific username or email address exists.
            raise forms.ValidationError(
                'An account with those details already exists. Try signing in '
                'or resetting your password instead.'
            )
        return cleaned

    def validate_unique(self):
        # Duplicate usernames/emails are handled generically in clean(); skip
        # Django's field-level unique check so it cannot reveal which one hit.
        exclude = self._get_validation_exclusions()
        exclude.add('username')
        exclude.add('email')
        try:
            self.instance.validate_unique(exclude=exclude)
        except ValidationError as error:
            self._update_errors(error)

    def save(self, commit=True):
        user = super().save(commit=False)
        user.email = self.cleaned_data['email']
        from django.conf import settings
        user.is_active = not getattr(settings, 'REQUIRE_EMAIL_VERIFICATION', False)
        if commit:
            user.save()
        return user


class EmailPasswordResetForm(AccessibleFormMixin, PasswordResetForm):
    """Password reset form that only emails accounts with a matching active user."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['email'].widget.attrs.update({
            'placeholder': 'Enter your account email',
            'autocomplete': 'email',
            'inputmode': 'email',
        })

    def send_mail(
        self,
        subject_template_name,
        email_template_name,
        context,
        from_email,
        to_email,
        html_email_template_name=None,
    ):
        """Send reset email and propagate transport errors to SafePasswordResetView."""
        from django.core.mail import EmailMultiAlternatives
        from django.template import loader

        subject = loader.render_to_string(subject_template_name, context)
        subject = ''.join(subject.splitlines())
        body = loader.render_to_string(email_template_name, context)

        email_message = EmailMultiAlternatives(subject, body, from_email, [to_email])
        if html_email_template_name is not None:
            html_email = loader.render_to_string(html_email_template_name, context)
            email_message.attach_alternative(html_email, 'text/html')
        email_message.send()

    def get_users(self, email):
        return User._default_manager.filter(email__iexact=email, is_active=True).exclude(password__startswith='!')


class AccessibleSetPasswordForm(AccessibleFormMixin, SetPasswordForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['new_password1'].widget.attrs['autocomplete'] = 'new-password'
        self.fields['new_password1'].widget.attrs['placeholder'] = 'New password'
        self.fields['new_password2'].widget.attrs['autocomplete'] = 'new-password'
        self.fields['new_password2'].widget.attrs['placeholder'] = 'Confirm new password'


class OTPForm(AccessibleFormMixin, forms.Form):
    code = forms.CharField(
        label='Security code',
        min_length=6,
        max_length=6,
        widget=forms.TextInput(attrs={
            'placeholder': '6-digit code',
            'autocomplete': 'one-time-code',
            'inputmode': 'numeric',
            'pattern': '[0-9]{6}',
        }),
    )

    def clean_code(self):
        code = (self.cleaned_data.get('code') or '').strip()
        if not code.isdigit():
            raise forms.ValidationError('Enter the 6-digit code.')
        return code


class PasswordResetRequestForm(AccessibleFormMixin, forms.Form):
    identifier = forms.CharField(
        label='Email or username',
        max_length=254,
        widget=forms.TextInput(attrs={
            'placeholder': 'Email or username',
            'autocomplete': 'username',
            'autocapitalize': 'none',
            'spellcheck': 'false',
        }),
    )


class OTPPasswordResetConfirmForm(AccessibleFormMixin, forms.Form):
    code = forms.CharField(
        label='Reset code',
        min_length=6,
        max_length=6,
        widget=forms.TextInput(attrs={
            'placeholder': '6-digit code',
            'autocomplete': 'one-time-code',
            'inputmode': 'numeric',
            'pattern': '[0-9]{6}',
        }),
    )
    new_password1 = forms.CharField(
        label='New password',
        widget=forms.PasswordInput(attrs={
            'autocomplete': 'new-password',
            'placeholder': 'New password',
        }),
    )
    new_password2 = forms.CharField(
        label='Confirm new password',
        widget=forms.PasswordInput(attrs={
            'autocomplete': 'new-password',
            'placeholder': 'Confirm new password',
        }),
    )

    def clean_code(self):
        code = (self.cleaned_data.get('code') or '').strip()
        if not code.isdigit():
            raise forms.ValidationError('Enter the 6-digit code.')
        return code

    def clean(self):
        cleaned = super().clean()
        p1 = cleaned.get('new_password1')
        p2 = cleaned.get('new_password2')
        if p1 and p2 and p1 != p2:
            self.add_error('new_password2', 'The two password fields didn’t match.')
        return cleaned


class PeerResetRequestForm(AccessibleFormMixin, forms.Form):
    username = forms.CharField(
        label='Your username',
        max_length=150,
        widget=forms.TextInput(attrs={
            'placeholder': 'Your username',
            'autocomplete': 'username',
            'autocapitalize': 'none',
            'spellcheck': 'false',
        }),
    )

    def clean_username(self):
        username = (self.cleaned_data.get('username') or '').strip()
        if not username:
            raise forms.ValidationError('Enter your username.')
        return username


class PeerResetConfirmForm(AccessibleFormMixin, forms.Form):
    username = forms.CharField(
        label='Your username',
        max_length=150,
        widget=forms.TextInput(attrs={
            'placeholder': 'Your username',
            'autocomplete': 'username',
            'autocapitalize': 'none',
            'spellcheck': 'false',
        }),
    )
    new_password1 = forms.CharField(
        label='New password',
        widget=forms.PasswordInput(attrs={
            'autocomplete': 'new-password',
            'placeholder': 'New password',
        }),
    )
    new_password2 = forms.CharField(
        label='Confirm new password',
        widget=forms.PasswordInput(attrs={
            'autocomplete': 'new-password',
            'placeholder': 'Confirm new password',
        }),
    )

    def clean_username(self):
        username = (self.cleaned_data.get('username') or '').strip()
        if not username:
            raise forms.ValidationError('Enter your username.')
        return username

    def clean(self):
        cleaned = super().clean()
        p1 = cleaned.get('new_password1')
        p2 = cleaned.get('new_password2')
        if p1 and p2 and p1 != p2:
            self.add_error('new_password2', 'The two password fields didn’t match.')
        return cleaned


class TrustedContactAddForm(AccessibleFormMixin, forms.Form):
    username = forms.CharField(
        label='Trusted contact username',
        max_length=150,
        widget=forms.TextInput(attrs={
            'placeholder': 'Enter username',
            'autocapitalize': 'none',
            'spellcheck': 'false',
        }),
    )
