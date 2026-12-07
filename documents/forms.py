import io
import os

from django import forms
from django.contrib.auth.models import User
from PIL import Image, UnidentifiedImageError

from config.forms import AccessibleFormMixin

from .models import Document, DocumentShare
from .preview import MAX_IMAGE_PIXELS

MAX_UPLOAD_SIZE = 10 * 1024 * 1024  # 10 MB

# Extension -> acceptable content types + magic prefix (defence in depth).
ALLOWED_UPLOADS = {
    '.pdf': (('application/pdf',), b'%PDF-'),
    '.png': (('image/png',), b'\x89PNG\r\n\x1a\n'),
    '.jpg': (('image/jpeg', 'image/jpg'), b'\xff\xd8\xff'),
    '.jpeg': (('image/jpeg', 'image/jpg'), b'\xff\xd8\xff'),
    '.txt': (('text/plain',), None),
}


def sanitize_filename(name):
    """Keep a display-safe basename; never let a client choose a storage path."""
    name = os.path.basename((name or '').replace('\\', '/'))
    name = ''.join(
        char for char in name
        if char.isprintable() and char not in '\r\n\x00'
    ).strip()
    return (name or 'document')[:255]


def detect_content_type(uploaded_file, extension):
    declared = (uploaded_file.content_type or '').split(';', 1)[0].strip().lower()

    accepted, _ = ALLOWED_UPLOADS[extension]
    if declared in accepted:
        # Always store the canonical type, never a client-supplied alias.
        return accepted[0]

    # Some browsers send a generic type for .txt; fall back to the extension's
    # canonical type after the signature check below.
    if declared in ('', 'application/octet-stream'):
        return accepted[0]

    return None


class DocumentUploadForm(AccessibleFormMixin, forms.ModelForm):
    file = forms.FileField(
        required=True,
        widget=forms.ClearableFileInput(
            attrs={'accept': '.pdf,.png,.jpg,.jpeg,.txt'}
        ),
    )

    class Meta:
        model = Document
        fields = ['title']

    def clean_title(self):
        title = (self.cleaned_data.get('title') or '').strip()
        if not title:
            raise forms.ValidationError('Enter a document title.')
        return title

    def clean_file(self):
        uploaded_file = self.cleaned_data.get('file')

        if not uploaded_file:
            raise forms.ValidationError('Please select a file.')

        uploaded_file.name = sanitize_filename(uploaded_file.name)

        if uploaded_file.size == 0:
            raise forms.ValidationError('The selected file is empty.')

        extension = os.path.splitext(uploaded_file.name)[1].lower()
        if extension not in ALLOWED_UPLOADS:
            raise forms.ValidationError(
                'Unsupported file type. Allowed: PDF, PNG, JPG, TXT.'
            )

        if uploaded_file.size > MAX_UPLOAD_SIZE:
            raise forms.ValidationError('File size must not exceed 10 MB.')

        raw = uploaded_file.read(MAX_UPLOAD_SIZE + 1)
        uploaded_file.seek(0)
        if not raw:
            raise forms.ValidationError('The selected file is empty.')
        if len(raw) > MAX_UPLOAD_SIZE:
            raise forms.ValidationError('File size must not exceed 10 MB.')

        _, magic = ALLOWED_UPLOADS[extension]
        if magic is not None and not raw[:8].startswith(magic):
            raise forms.ValidationError(
                'The file contents do not match its extension.'
            )

        if extension == '.txt':
            if b'\x00' in raw:
                raise forms.ValidationError('The text file contains binary data.')
            try:
                raw.decode('utf-8')
            except UnicodeDecodeError:
                raise forms.ValidationError('Text files must be valid UTF-8 text.')

        if extension in ('.png', '.jpg', '.jpeg'):
            try:
                img = Image.open(io.BytesIO(raw))
                if img.width * img.height > MAX_IMAGE_PIXELS:
                    raise forms.ValidationError('Image dimensions exceed the allowed limit.')
                img.verify()
            except forms.ValidationError:
                raise
            except (UnidentifiedImageError, OSError, SyntaxError, ValueError):
                raise forms.ValidationError('The image file appears to be invalid or corrupted.')

        content_type = detect_content_type(uploaded_file, extension)
        if content_type is None:
            raise forms.ValidationError('Invalid file type.')

        # Persist validated values on the instance for the view to use.
        self.cleaned_data['extension'] = extension
        self.cleaned_data['detected_content_type'] = content_type
        return uploaded_file


class ShareForm(AccessibleFormMixin, forms.Form):
    username = forms.CharField(
        label='Share with (username or email)',
        max_length=254,
        widget=forms.TextInput(attrs={
            'placeholder': 'Username or email address',
            'autocapitalize': 'none',
            'spellcheck': 'false',
            'autocomplete': 'off',
        }),
    )
    permission = forms.ChoiceField(
        label='Permission',
        choices=DocumentShare.Permission.choices,
        initial=DocumentShare.Permission.VIEW,
    )
    expires_in = forms.ChoiceField(
        label='Access expires',
        required=False,
        choices=[
            ('', 'Never'),
            ('1h', 'In 1 hour'),
            ('24h', 'In 24 hours'),
            ('7d', 'In 7 days'),
            ('30d', 'In 30 days'),
        ],
        initial='',
    )

    def clean_username(self):
        identifier = (self.cleaned_data.get('username') or '').strip()
        if not identifier:
            raise forms.ValidationError('Enter a username or email address.')

        exact = User.objects.filter(username=identifier, is_active=True).first()
        if exact is not None:
            self.target_user = exact
            return exact.username

        matches = list(
            User.objects.filter(username__iexact=identifier, is_active=True).order_by('id')[:2]
        )
        if len(matches) == 1:
            self.target_user = matches[0]
            return matches[0].username
        if len(matches) > 1:
            raise forms.ValidationError('More than one account matches that username. Enter the exact username.')

        if '@' in identifier:
            email_matches = list(
                User.objects.filter(email__iexact=identifier, is_active=True).order_by('id')[:2]
            )
            if len(email_matches) == 1:
                self.target_user = email_matches[0]
                return email_matches[0].username
            if len(email_matches) > 1:
                raise forms.ValidationError('More than one account matches that email address. Ask the person for their exact username.')

        raise forms.ValidationError('No active user found with that username or email address.')

    def clean_expires_in(self):
        value = (self.cleaned_data.get('expires_in') or '').strip()
        allowed = {'', '1h', '24h', '7d', '30d'}
        if value not in allowed:
            raise forms.ValidationError('Choose a valid expiry option.')
        return value

    def expiry_datetime(self):
        from django.utils import timezone
        from datetime import timedelta
        value = self.cleaned_data.get('expires_in') or ''
        mapping = {
            '1h': timedelta(hours=1),
            '24h': timedelta(hours=24),
            '7d': timedelta(days=7),
            '30d': timedelta(days=30),
        }
        delta = mapping.get(value)
        return timezone.now() + delta if delta else None
