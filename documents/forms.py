import os

from django import forms
from django.contrib.auth.models import User

from .models import Document, DocumentShare

MAX_UPLOAD_SIZE = 10 * 1024 * 1024  # 10 MB

# Extension -> acceptable content types + magic prefix (defence in depth).
ALLOWED_UPLOADS = {
    '.pdf': (('application/pdf',), b'%PDF-'),
    '.png': (('image/png',), b'\x89PNG\r\n\x1a\n'),
    '.jpg': (('image/jpeg',), b'\xff\xd8\xff'),
    '.jpeg': (('image/jpeg',), b'\xff\xd8\xff'),
    '.txt': (('text/plain',), None),
}


def detect_content_type(uploaded_file, extension):
    declared = (uploaded_file.content_type or '').lower()

    accepted, _ = ALLOWED_UPLOADS[extension]
    if declared in accepted:
        return declared

    # Some browsers send a generic type for .txt; fall back to the extension's
    # canonical type after the signature check below.
    if declared in ('', 'application/octet-stream'):
        return accepted[0]

    return None


class DocumentUploadForm(forms.ModelForm):
    file = forms.FileField(
        required=True,
        widget=forms.ClearableFileInput(
            attrs={'accept': '.pdf,.png,.jpg,.jpeg,.txt'}
        ),
    )

    class Meta:
        model = Document
        fields = ['title']

    def clean_file(self):
        uploaded_file = self.cleaned_data.get('file')

        if not uploaded_file:
            raise forms.ValidationError('Please select a file.')

        extension = os.path.splitext(uploaded_file.name)[1].lower()
        if extension not in ALLOWED_UPLOADS:
            raise forms.ValidationError(
                'Unsupported file type. Allowed: PDF, PNG, JPG, TXT.'
            )

        if uploaded_file.size > MAX_UPLOAD_SIZE:
            raise forms.ValidationError('File size must not exceed 10 MB.')

        _, magic = ALLOWED_UPLOADS[extension]
        header = uploaded_file.read(8)
        uploaded_file.seek(0)

        if magic is not None and not header.startswith(magic):
            raise forms.ValidationError(
                'The file contents do not match its extension.'
            )

        if extension == '.txt' and b'\x00' in uploaded_file.read(1024):
            uploaded_file.seek(0)
            raise forms.ValidationError('The text file contains binary data.')
        uploaded_file.seek(0)

        content_type = detect_content_type(uploaded_file, extension)
        if content_type is None:
            raise forms.ValidationError('Invalid file type.')

        # Persist validated values on the instance for the view to use.
        self.cleaned_data['extension'] = extension
        self.cleaned_data['detected_content_type'] = content_type
        return uploaded_file


class ShareForm(forms.Form):
    username = forms.CharField(
        label='Share with (username)',
        max_length=150,
        widget=forms.TextInput(attrs={'placeholder': 'e.g. abhilasha'}),
    )
    permission = forms.ChoiceField(
        label='Permission',
        choices=DocumentShare.Permission.choices,
        initial=DocumentShare.Permission.VIEW,
    )

    def clean_username(self):
        username = self.cleaned_data['username'].strip()

        try:
            self.target_user = User.objects.get(username__iexact=username)
        except User.DoesNotExist:
            raise forms.ValidationError('No user with that username exists.')

        return self.target_user.username
