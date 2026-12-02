import boto3

# В реальном облаке endpoint_url и ключи не нужны — работает IAM-роль инстанса
client = boto3.client(
    "secretsmanager",
    endpoint_url="http://localhost:4566",
    region_name="us-east-1",
    aws_access_key_id="test",
    aws_secret_access_key="test"
)

response = client.get_secret_value(SecretId="prod/jwt_secret")
print("Секрет из Cloud Secrets Manager:", response["SecretString"])