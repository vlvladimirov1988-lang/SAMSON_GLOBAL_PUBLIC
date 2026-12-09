# Реестр подтверждений

`config/verified.json` — единственный допуск в рабочие подписки.

Обязательные поля: fingerprint SHA-256 URI без fragment; status=ПРОВЕРЕНО; vpn_connected=true; traffic_confirmed=true; egress_ip_verified=true; country_verified=true; tested_at; expires_at; evidence.

Дополнительные измерения для специальных сборок:
- latency_ms — измеренный ping;
- download_mbps — измеренная загрузка;
- success_rate — доля успешных независимых тестов от 0 до 1;
- sample_count — число независимых тестов;
- mobile_compatibility_verified=true — отдельная проверка на мобильной сети/устройстве;
- backup_role_verified=true — успешная проверка резервного переключения.

Сервисные категории требуют route_policy_verified=true и явного categories с доказательствами тестов конкретного сервиса. Эти поля не создают доказательства автоматически.

Пример (только схема, не реальный сервер):
```json
{
  "records": [{
    "fingerprint": "SHA256-URI",
    "status": "ПРОВЕРЕНО",
    "vpn_connected": true,
    "traffic_confirmed": true,
    "egress_ip_verified": true,
    "country_verified": true,
    "tested_at": "2026-12-09T10:00:00+00:00",
    "expires_at": "2026-12-10T10:00:00+00:00",
    "evidence": "ссылка или ID журнала теста",
    "country": "ГЕРМАНИЯ",
    "region": "БЕРЛИН",
    "operator": "НЕИЗВЕСТНО",
    "route_policy_verified": false,
    "categories": [],
    "latency_ms": 64,
    "download_mbps": 42,
    "success_rate": 0.98,
    "sample_count": 25,
    "mobile_compatibility_verified": false,
    "backup_role_verified": false
  }]
}
```

Один TCP connect, ответ источника или ping до сервера недостаточны. Нужны реальное VPN-подключение, прохождение трафика через туннель и проверенный внешний IP. Страну назначать только по этому IP; оператор — только по независимому подтверждению, иначе НЕИЗВЕСТНО.

Просроченные и неподтверждённые записи не публикуются. Отсутствие измерения не трактуется как нулевое значение или высокий рейтинг.
