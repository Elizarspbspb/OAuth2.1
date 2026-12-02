# Разрешаем приложению только читать секрет
path "secret/data/myapp" {
  capabilities = ["read"]
}