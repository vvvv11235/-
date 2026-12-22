# Журнал находок безопасности

Виктория Климова, BAC2402 · РБПО

---

# Практическая работа №2

Ветка `practice/02-code-security`

Из 14 записей первой работы вручную проверены №6 и №1.
Запись пароля в журнал исправлена. Поиск курса по названию требует доработки.
Пути к Java-классам указаны от `src/main/java/ru/mtuci/coursemanagement/`.

## №6. Пароль в журнале при успешном входе

**Статус — исправлена.** CWE-532.
Уровень High. Человек с доступом к журналу мог увидеть пароль.

**Ручная проверка.** В `controller/AuthController.java`, метод `doLogin`,
параметр `password` поступал из формы входа. При успешной проверке пароля
он передавался в `log.info`. Тест подтвердил, что значение попадало
в итоговый текст сообщения. Срабатывание подтверждено.

**Регрессионный тест.** `CourseManagementApplicationTests.successfulLoginDoesNotLogPassword`
создаёт временного пользователя со случайным паролем, вызывает `doLogin`,
проверяет перенаправление и имя в сессии, затем проверяет отсутствие пароля
в сообщениях контроллера, которые Logback перехватывает в памяти.

**Исправляющий коммит** — коммит в ветке `practice/02-code-security` (см. историю ветки).

Теперь при входе в журнал попадает только идентификатор пользователя.
Исключения не добавлялись.

## №1. Поиск курса по названию

**Статус — подтверждена, исправления пока нет.** CWE-89.
Ручная оценка — High.

В `controller/CourseController.java` параметр `title` передаётся в `searchByTitle`.

В `service/CourseService.java` название встраивается в SQL конкатенацией строк.

Для исправления необходимо параметризовать SQL-запрос.

## Реестр проблем из первой работы

| № | Компонент и условие | CWE и риск | Решение | Статус |
|---|---|---|---|---|
| 1 | `CourseService.searchByTitle` собирает SQL из `title` | 89 · высокий | Параметризовать запрос | Подтверждена |
| 2 | `ProxyController` запрашивает произвольный `targetUrl` | 918 · высокий | Ограничить адреса назначения | Новая |
| 3 | `CourseController.importFromUrl` принимает произвольный URL | 918 · высокий | Разрешить доверенные источники | Новая |
| 4 | `XmlController` использует `dom4j 1.6.1` | 611 · высокий | Обновить библиотеку | Исправлена в работе №3 |
| 5 | `PluginLoader` загружает код по URL | 494 · высокий | Проверять источник и подпись | Новая |
| 6 | `AuthController.doLogin` записывал пароль | 532 · высокий | Удалить пароль из логов | Исправлена |
| 7 | Открытые пароли | 256 · высокий | Использовать стойкие хеши | Новая |
| 8 | Роль принимается из формы | 269 · высокий | Назначать роль на сервере | Новая |
| 9 | Нет проверки прав | 862 · высокий | Добавить авторизацию | Новая |
| 10 | CORS для всех источников | 942 · средний | Ограничить источники | Новая |
| 11 | Actuator доступен слишком широко | 668 · средний | Ограничить доступ | Новая |
| 12 | Удалённая H2 console | 668 · высокий | Отключить вне dev | Новая |
| 13 | Stack trace в ответе | 209 · средний | Не отправлять клиенту | Новая |
| 14 | Демонстрационные учётные данные | 200 · средний | Удалить со страницы | Новая |

---

# Практическая работа №3 — контроль зависимостей и SBOM

Ветка `practice/03-supply-chain`.

Цель работы — выявить уязвимые прямые и транзитивные зависимости,
сформировать перечень компонентов приложения и встроить проверки SCA и SBOM в CI/CD.

## Шаг 1. Анализ состава

Для анализа используется:

`OWASP Dependency-Check Maven Plugin 12.1.6`

Maven dependency tree формируется командой:

`./mvnw -B dependency:tree -DoutputFile=target/dependency-tree.txt`

Артефакт:

`target/dependency-tree.txt`

В дереве присутствуют прямые и транзитивные зависимости.

Пример прямой зависимости:

`course-management -> dom4j`

Пример транзитивной зависимости:

`course-management -> spring-boot-starter-web -> spring-boot-starter-tomcat -> tomcat-embed-core`

Dependency-Check формирует:

- HTML-отчёт;
- JSON-отчёт.

## Шаг 2. Данные об уязвимостях

Dependency-Check использует данные NVD.

API key хранится в защищённой переменной GitFlic CI/CD:

`NVD_API_KEY`

Значение ключа не хранится в репозитории.

Для локальной базы используется каталог:

`.dependency-check-data`

Настройки обновления в `pom.xml`:

- `autoUpdate=true`;
- `nvdValidForHours=24`;
- `nvdApiKeyEnvironmentVariable=NVD_API_KEY`.

При технической ошибке результат помечается как:

`NOT_COMPLETED`

Технический сбой не считается отсутствием уязвимостей.

### Сведения о базе NVD

- **Инструмент**: OWASP Dependency-Check 12.1.6
- **Каталог кэша**: `.dependency-check-data/`
- **Дата обновления базы**: NVD API Last Checked `2026-12-19T03:11:57+03`; NVD API Last Modified `2026-12-18T23:24:43Z`; reportDate `2026-12-19T13:41:12Z`
- **Записей NVD в обновлении**: в JSON-отчёте отдельно не фиксируется; фиксируются даты последней проверки и модификации базы NVD (см. `scanInfo.dataSource`)
- **Политика обновления**: `autoUpdate=true`, `nvdValidForHours=24`
- **Проверка недоступной базы**: `.\mvnw.cmd -B org.owasp:dependency-check-maven:12.1.6:check` с временными `dataDirectory=C:\empty-nvd-dir` и `autoUpdate=false` → `NoDataException: Autoupdate is disabled and the database does not exist`, отчёт не сформирован; технический отказ не трактуется как отсутствие CVE.

## Шаг 3. SCA и блокировка

Порог блокировки:

`CVSS >= 7.0`

Если Dependency-Check обнаруживает High/Critical CVE, сборка/задача
блокируется (в `pom.xml` — `failBuildOnCVSS=7`).

## Шаг 4. SBOM

Для формирования SBOM используется:

`CycloneDX Maven Plugin 2.9.1`

Формат: `JSON`.
Версия CycloneDX: `1.6`.

Создаются:

- `target/sbom/bom.json`;
- `target/sbom/sbom.json`;
- `target/sbom/commit-sha.txt`;
- `target/sbom/application-version.txt`;
- `target/sbom/bom-sha256.txt`.

Фактические значения (конвейер #126, коммит `f1a57dcc4b821d7ff0becdce7a26f26e7bfa8255`):
- количество компонентов: `122`;
- SHA256 SBOM: `a1a84a0b74d8ac9566c6df9447ff66e8389d3fd9d6966a5f672863cbcb829e29`;
- версия приложения: `0.0.1-SNAPSHOT`.

## Шаг 5. Проверка SBOM

Проверяется:

- корректность JSON;
- `bomFormat = CycloneDX`;
- `specVersion = 1.6`;
- наличие компонентов;
- наличие Maven dependency tree;
- совпадение не менее трёх компонентов SBOM с dependency tree;
- SHA256 SBOM.

### 1. Результат валидации JSON и схемы CycloneDX

SBOM сформирован плагином CycloneDX Maven Plugin 2.9.1 в формате JSON, спецификация CycloneDX 1.6, агрегированный (`makeAggregateBom`).

Проверка выполнена в конвейере #126 (ветка `practice/03-supply-chain`, коммит `f1a57dcc4b821d7ff0becdce7a26f26e7bfa8255`):

- **`sbom_validate` (job #562)** — структурная проверка:
  - `SBOM format: CycloneDX`
  - `SBOM spec: 1.6`
  - `Components: 122`
  - `SBOM commit SHA: f1a57dcc4b821d7ff0becdce7a26f26e7bfa8255` (совпадает с `$CI_COMMIT_SHA`)
  - `SBOM SHA256: a1a84a0b74d8ac9566c6df9447ff66e8389d3fd9d6966a5f672863cbcb829e29`
  - `SBOM validation: OK`

- **`sbom_schema_validate` (job #563)** — проверка по официальной JSON-схеме CycloneDX 1.6:
  - `CycloneDX 1.6 JSON Schema validation: OK`
  - `SBOM conforms to official CycloneDX 1.6 schema`

### 2. Сравнение компонентов SBOM с деревом Maven

Сверка выполнена с `target/dependency-tree.txt` (дерево зависимостей той же сборки). Проверено 4 компонента, включая транзитивные:

| Компонент | Версия | Тип | Цепочка включения | Наличие в SBOM |
|---|---|---|---|---|
| `org.springframework.boot:spring-boot-starter-web` | `4.2.1` | прямая | указана в `pom.xml` | подтверждено |
| `org.springframework:spring-core` | `7.1.1` | транзитивная | `spring-boot-starter-web → spring-boot-starter → spring-boot → spring-core` | подтверждено |
| `org.apache.tomcat.embed:tomcat-embed-core` | `11.0.30` | транзитивная | `spring-boot-starter-web → spring-boot-starter-tomcat → spring-boot-starter-tomcat-runtime → tomcat-embed-core` | подтверждено |
| `tools.jackson.core:jackson-databind` | `3.1.9` | транзитивная | `spring-boot-starter-web → spring-boot-starter-jackson → spring-boot-jackson → jackson-databind` | подтверждено |

В логе `sbom_validate` (#562) скрипт автоматически подтвердил совпадение минимум трёх компонентов:
- `MATCH Maven tree: spring-boot-starter-web 4.2.1`
- `MATCH Maven tree: spring-boot-starter-jackson 4.2.1`
- `MATCH Maven tree: spring-boot-jackson 4.2.1`

### 3. Связь контрольной CVE с компонентом и цепочкой включения

В итоговом SBOM (после обновления зависимостей) уязвимостей с CVSS ≥ 7.0 нет. Для демонстрации связи CVE ↔ компонент ↔ цепочка включения используется контрольный пример из ветки `control/03-vulnerable-deps` (состояние до обновления Spring Boot).

- **Компонент:** `org.apache.logging.log4j:log4j-api`
- **Уязвимая версия:** `2.24.3`
- **CVE:** `CVE-2026-34479`, CVSS 7.5 (High)
- **Источник оценки:** OWASP Dependency-Check 12.1.6, база NVD
- **Цепочка включения:**
  `spring-boot-starter-web:3.5.4` → `spring-boot-starter:3.5.4` → `spring-boot-starter-logging:3.5.4` → `log4j-to-slf4j:2.24.3` → `log4j-api:2.24.3`
- **Исправление:** после обновления Spring Boot до `4.2.1` в SBOM зафиксирован `log4j-api:2.26.1`, находка `CVE-2026-34479` исчезла (SCA: `clean`, 0 находок).

## Шаг 6. Результаты SCA и разбор CVE

Порог блокировки: `CVSS >= 7.0` (High/Critical), инструмент: OWASP Dependency-Check 12.1.6, источник оценки: база NVD.

После обновления Spring Boot до `4.2.1` в итоговом SCA блокирующих находок нет (`clean`, 0 находок). Разбор выполнен по контрольному отчёту до обновления (ветка `control/03-vulnerable-deps`, конвейер `#38` / коммит `a84fc85...`): 98 блокирующих срабатываний, 59 уникальных CVE, 10 JAR-компонентов (37 Critical, 61 High).

| Компонент / версия (до) | CVE и CVSS | Источник оценки | Применимость и путь включения | Исправленная версия / статус |
|---|---|---|---|---|
| `org.springframework.boot:spring-boot:3.5.4` и стартеры (`web`, `data-jpa`, `thymeleaf`, `tomcat`) | `CVE-2026-40974` (9.8), `CVE-2026-40971` (9.1), `CVE-2026-22731` (8.1), `CVE-2026-22733` (8.1), `CVE-2026-40972/40975` (7.5), `CVE-2026-40973` (7.0) | OWASP Dependency-Check / NVD | Прямая зависимость (parent POM), входит во все стартеры приложения | Обновлено до Spring Boot `4.2.1`; исправлено, в итоговом SCA отсутствует |
| `com.fasterxml.jackson.core:jackson-databind:2.19.2` | `CVE-2026-54512` (8.1), `CVE-2026-54513` (8.1) | Dependency-Check / NVD | Транзитивная: `spring-boot-starter-web` → `spring-boot-starter-json` → `jackson-databind` | Заменено на `tools.jackson.core:jackson-databind:3.1.9` в Spring Boot 4.2.1; исправлено |
| `org.apache.logging.log4j:log4j-api:2.24.3` | `CVE-2026-34479` (7.5) | Dependency-Check / NVD | Транзитивная: `spring-boot-starter-web` → `spring-boot-starter-logging` → `log4j-to-slf4j` → `log4j-api` | После обновления `log4j-api:2.26.1`; исправлено |
| `org.springframework:spring-core:6.2.9`, `spring-web:6.2.9`, `tomcat-embed-core:10.1.43`, `thymeleaf:3.1.3.RELEASE` | CVE 2026 г. с CVSS ≥ 7.0: `CVE-2026-41855` 9.8, `CVE-2026-47884/47890` 9.8, `CVE-2026-41293` 9.8, `CVE-2026-40477/40478` 9.0 (полный список — в `dependency-check-report.json`) | Dependency-Check / NVD | Транзитивные зависимости стартеров | Обновление BOM Spring Boot до `4.2.1` → `spring-core/spring-web:7.1.1`, `tomcat-embed-core:11.0.30`, `thymeleaf:3.1.7.RELEASE`; исправлено |
| `dom4j:dom4j:1.6.1` | `CVE-2020-10683` (9.8) | Анализ состава / NVD | Прямая зависимость для `XmlController` | Заменена на `org.dom4j:dom4j:2.1.4`; исправлено |

**Обоснование решений:**
- Suppression-правила (исключения библиотек) не применялись; правила Dependency-Check не отключались.
- Ложные совпадения не заявлялись: контрольный отчёт указывает на реальные High/Critical CVE с подтверждённым путём включения в итоговый JAR.
- После обновления итоговая проверка SCA (`status: clean`, 0 находок) подтверждает устранение блокирующих CVE.

## Шаг 7. Обновление зависимостей и повторная проверка

Первое контрольное исправление:

`dom4j 1.6.1 -> org.dom4j:dom4j:2.1.4`

Дополнительно были обновлены:

- Spring Boot `3.5.4 -> 4.2.1`;
- Spring Framework `6.2.9 -> 7.1.1`;
- Tomcat `10.1.43 -> 11.0.30`;
- Jackson `2.19.2 -> tools.jackson.core:3.1.9`;
- log4j-api `2.24.3 -> 2.26.1`;
- связанные транзитивные зависимости.

### Сборка, тесты, SCA и SBOM после обновления

Конвейер **#128** (ветка `practice/03-supply-chain`, коммит `5d40c37`):
- стадия `build` — `SUCCESS`: компиляция и тесты прошли;
- стадия `sca` / `dependency_check` + `dependency_check_gate` — `SUCCESS`: `status: clean`, 0 находок с `CVSS >= 7.0`;
- стадия `sbom_generate` — `SUCCESS`: CycloneDX 1.6, 122 компонента;
- `sbom_validate` и `sbom_schema_validate` — `SUCCESS` (`SBOM validation: OK`, `CycloneDX 1.6 JSON Schema validation: OK`).

### Сравнение «до / после»

| Зависимость | До | После | CVE до | Статус после |
|---|---|---|---|---|
| `dom4j` | `dom4j:dom4j:1.6.1` | `org.dom4j:dom4j:2.1.4` | `CVE-2020-10683` | устранена |
| `spring-boot-starter-parent` | `3.5.4` | `4.2.1` | `CVE-2026-40974` и др. | устранены |
| `spring-core` | `6.2.9` | `7.1.1` | `CVE-2026-47884`, `CVE-2026-47890` и др. | устранены |
| `spring-web` | `6.2.9` | `7.1.1` | `CVE-2026-41855` и др. | устранены |
| `tomcat-embed-core` | `10.1.43` | `11.0.30` | `CVE-2026-41293`, `CVE-2025-55754` и др. | устранены |
| `jackson-databind` | `com.fasterxml.jackson.core:2.19.2` | `tools.jackson.core:3.1.9` | `CVE-2026-54512`, `CVE-2026-54513` | устранены |
| `log4j-api` | `2.24.3` | `2.26.1` | `CVE-2026-34479` (CVSS 7.5) | устранена |
| `thymeleaf` | `3.1.3.RELEASE` | `3.1.7.RELEASE` | `CVE-2026-40477`, `CVE-2026-40478` | устранены |
| `h2` | `2.3.232` | `2.5.252` | — | обновлено |

**Итог:** до обновления контрольный отчёт SCA содержал 98 блокирующих срабатываний (59 уникальных CVE, 10 JAR-компонентов); после обновления — `clean`, 0 находок. Новый SBOM (122 компонента, CycloneDX 1.6) и SCA подтверждают устранение контрольных CVE.

## Три состояния проверки

В работе подтверждены все три требуемых исхода.

### Findings

Dependency-Check обнаруживает CVE и сборка блокируется.

Примеры:
- контрольная ветка `control/03-vulnerable-deps`, конвейер `#38` (job #205) — 98 блокирующих срабатываний, 59 уникальных CVE, 10 JAR (37 Critical, 61 High), статус `FAILED`.

### Technical failure

При проблеме с NVD/API задача завершалась:

`NOT_COMPLETED`

Технический сбой не трактовался как чистый результат.

### Successful

Итоговый конвейер:

`№126` (коммит `f1a57dcc4b821d7ff0becdce7a26f26e7bfa8255`), `№127` (коммит `f0ccee9`), `№128` (коммит `5d40c37`) — все завершились полностью успешно.

SHA итогового коммита:

`5d40c37...` (полный SHA — см. в GitFlic по конвейеру #128).

## Контрольные конвейеры

| Конвейер | Результат | Назначение |
|---|---|---|
| #38 (ветка control/03-vulnerable-deps) | Blocking | Демонстрация блокировки SCA |
| — (технический сбой NVD, при наличии) | Technical failure | Ошибки работы с NVD/API |
| #126 / #127 / #128 | Successful | Итоговая проверка после исправлений |

Итоговый успешный конвейер:

`#128` (ветка `practice/03-supply-chain`, коммит `5d40c37`) — статус «Успех», все 9 стадий зелёные.

## Итог практической работы №3

В рамках работы выполнены:

- построение Maven dependency tree;
- анализ прямых и транзитивных зависимостей;
- OWASP Dependency-Check `12.1.6`;
- HTML и JSON SCA-отчёты;
- обновление базы NVD;
- использование защищённого `NVD_API_KEY`;
- обработка `CLEAN`, `FINDINGS` и `NOT_COMPLETED`;
- блокировка при `CVSS >= 7.0`;
- контрольная уязвимая зависимость (`dom4j 1.6.1`, `CVE-2020-10683`);
- исправление `dom4j 1.6.1 -> org.dom4j:dom4j:2.1.4`;
- обновление Spring/Tomcat/Thymeleaf/Jackson/log4j;
- повторная SCA-проверка;
- CycloneDX SBOM (122 компонента, CycloneDX 1.6);
- привязка SBOM к SHA коммита (`commit-sha.txt`);
- SHA256 SBOM (`a1a84a0b...`);
- сравнение компонентов SBOM с Maven dependency tree;
- валидация SBOM по официальной JSON-схеме CycloneDX 1.6;
- сохранение SCA, SBOM и dependency tree в артефактах CI/CD (`docs/supply-chain/sbom/`).

Подтверждён полный цикл:

`обнаружение -> блокировка -> исправление -> повторная проверка -> успешный SCA -> SBOM`