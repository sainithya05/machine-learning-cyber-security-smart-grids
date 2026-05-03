from django import forms

class CSVUploadForm(forms.Form):
    csv_file = forms.FileField(
        label='Upload ICS Traffic CSV',
        widget=forms.ClearableFileInput(attrs={'class': 'form-control', 'accept': '.csv'})
    )
