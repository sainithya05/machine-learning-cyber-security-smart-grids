from django import forms

class ReportFilterForm(forms.Form):
    ATTACK_CHOICES = [('', 'All Attack Types'), ('DoS', 'DoS'), ('Replay', 'Replay'),
                      ('FalseDataInjection', 'False Data Injection'),
                      ('UnauthorizedAccess', 'Unauthorized Access'), ('ScanProbe', 'Scan Probe')]
    SEVERITY_CHOICES = [('', 'All Severities'), ('Low', 'Low'), ('Medium', 'Medium'),
                        ('High', 'High'), ('Critical', 'Critical')]

    attack_type = forms.ChoiceField(choices=ATTACK_CHOICES, required=False,
                                     widget=forms.Select(attrs={'class': 'form-select'}))
    severity = forms.ChoiceField(choices=SEVERITY_CHOICES, required=False,
                                  widget=forms.Select(attrs={'class': 'form-select'}))
    date_from = forms.DateField(required=False, widget=forms.DateInput(
        attrs={'class': 'form-control', 'type': 'date'}))
    date_to = forms.DateField(required=False, widget=forms.DateInput(
        attrs={'class': 'form-control', 'type': 'date'}))
