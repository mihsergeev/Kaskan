{{- /* Kaskan: одна компактная JSON-строка на уязвимость, только нужные поля (как grype.tmpl).
Полный JSON Trivy кладет к каждой уязвимости описание, ссылки и метаданные и на сервере
с ядром Linux вырастает до сотни мегабайт. */ -}}
{{- range . -}}
{{- $class := .Class -}}{{- $type := .Type -}}
{{- range .Vulnerabilities -}}
{{ dict "Class" $class "Type" $type "PkgName" .PkgName "InstalledVersion" .InstalledVersion "VulnerabilityID" .VulnerabilityID "VendorIDs" .VendorIDs "FixedVersion" .FixedVersion "Status" (print .Status) "Severity" .Severity "CVSS" .CVSS | toJson }}
{{ end -}}
{{- end -}}
