from django import forms

class FilterForm(forms.Form):
    PROTOCOL_CHOICES = [('', 'All Protocols'), ('IEC104', 'IEC 104'),
                        ('IEC61850', 'IEC 61850'), ('Modbus', 'Modbus'), ('DNP3', 'DNP3')]
    SEVERITY_CHOICES = [('', 'All Severities'), ('Low', 'Low'),
                        ('Medium', 'Medium'), ('High', 'High'), ('Critical', 'Critical')]

    protocol = forms.ChoiceField(choices=PROTOCOL_CHOICES, required=False,
                                  widget=forms.Select(attrs={'class': 'form-select'}))
    severity = forms.ChoiceField(choices=SEVERITY_CHOICES, required=False,
                                  widget=forms.Select(attrs={'class': 'form-select'}))
    date_from = forms.DateField(required=False, widget=forms.DateInput(
        attrs={'class': 'form-control', 'type': 'date'}))
    date_to = forms.DateField(required=False, widget=forms.DateInput(
        attrs={'class': 'form-control', 'type': 'date'}))
    is_resolved = forms.ChoiceField(
        choices=[('', 'All'), ('0', 'Unresolved'), ('1', 'Resolved')],
        required=False, widget=forms.Select(attrs={'class': 'form-select'}))
