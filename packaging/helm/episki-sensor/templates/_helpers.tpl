{{/* Name and labels shared by every object the chart creates. */}}
{{- define "episki-sensor.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "episki-sensor.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "episki-sensor.labels" -}}
{{ include "episki-sensor.selectorLabels" . }}
app.kubernetes.io/version: {{ .Values.image.tag | default .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{/* The Secret holding the enrollment token, and its key. */}}
{{- define "episki-sensor.tokenSecret" -}}
{{- if .Values.enrollment.existingSecret -}}
{{- .Values.enrollment.existingSecret -}}
{{- else -}}
{{- printf "%s-enrollment" (include "episki-sensor.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "episki-sensor.tokenKey" -}}
{{- if .Values.enrollment.existingSecret -}}
{{- .Values.enrollment.existingSecretKey | default "token" -}}
{{- else -}}
token
{{- end -}}
{{- end -}}
