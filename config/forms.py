class AccessibleFormMixin:
    """Give every rendered field a stable help/error description target."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for name, field in self.fields.items():
            id_for_label = self[name].id_for_label
            if not id_for_label:
                continue
            described_by = []
            if field.help_text:
                described_by.append(f'{id_for_label}-help')
            described_by.append(f'{id_for_label}-errors')
            field.widget.attrs['aria-describedby'] = ' '.join(described_by)

    def full_clean(self):
        super().full_clean()
        for name, field in self.fields.items():
            if name in self.errors:
                field.widget.attrs['aria-invalid'] = 'true'
