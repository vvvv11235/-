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

**Исправляющий коммит** — `<хеш коммита из практики 2>`.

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

`OWASP Dependency-Check Maven Plugin 12.1.1`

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

- **Инструмент**: OWASP Dependency-Check 12.1.1
- **Каталог кэша**: `.dependency-check-data/`
- **Дата обновления базы**: NVD API Last Checked `2026-12-19T03:11:57+03`; NVD API Last Modified `2026-12-18T23:24:43Z`; reportDate `2026-12-19T13:41:12Z`
- **Записей NVD в обновлении**: в JSON-отчёте отдельно не фиксируется; фиксируются даты последней проверки и модификации базы NVD (см. `scanInfo.dataSource`)
- **Политика обновления**: `autoUpdate=true`, `nvdValidForHours=24`
- **Проверка недоступной базы**: `.\mvnw.cmd -B org.owasp:dependency-check-maven:12.1.1:check` с временными `dataDirectory=C:\empty-nvd-dir` и `autoUpdate=false` → `NoDataException: Autoupdate is disabled and the database does not exist`, отчёт не сформирован; технический отказ не трактуется как отсутствие CVE.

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
- `target/sbom/commit-sha.txt`;
- `target/sbom/application-version.txt`;
- `target/sbom/bom-sha256.txt`.

## Шаг 5. Проверка SBOM

Проверяется:

- корректность JSON;
- `bomFormat = CycloneDX`;
- `specVersion = 1.6`;
- наличие компонентов;
- наличие Maven dependency tree;
- совпадение не менее трёх компонентов SBOM с dependency tree;
- SHA256 SBOM.

## Шаг 6. Результаты SCA

### Контрольная зависимость dom4j

**Статус — исправлена.**

Исходная зависимость:

`dom4j:dom4j:1.6.1`

Dependency-Check обнаруживал:

`CVE-2020-10683`

Цепочка включения:

`course-management -> dom4j:dom4j:1.6.1`

Зависимость была обновлена до:

`org.dom4j:dom4j:2.1.4`

Исправляющий коммит:

`<хеш коммита с обновлением dom4j>`

После обновления CVE исчезла из результатов Dependency-Check.

Suppression-правила для этого исправления не использовались.

| Состояние | Версия | Результат |
|---|---|---|
| До | `dom4j 1.6.1` | CVE присутствует |
| После | `dom4j 2.1.4` | `CVE-2020-10683` отсутствует |

### spring-core

В промежуточных проверках для `spring-core 6.2.9` были обнаружены High/Critical CVE, включая:

- `CVE-2026-47884`;
- `CVE-2026-47890`;
- `CVE-2026-47891`;
- `CVE-2026-47892`;
- `CVE-2026-59313`;
- `CVE-2026-59283`.

Цепочка включения:

`course-management -> Spring Boot -> Spring Framework -> spring-core`

Статус: **исправлена обновлением Spring Framework / Spring Boot.**

### tomcat-embed-core

В промежуточных проверках для `tomcat-embed-core 10.1.43` были обнаружены High/Critical CVE.

Цепочка включения:

`course-management -> spring-boot-starter-web -> spring-boot-starter-tomcat -> tomcat-embed-core`

Статус: **исправлена обновлением Tomcat.**

### thymeleaf

В промежуточных проверках для `thymeleaf 3.1.3.RELEASE` были обнаружены:

- `CVE-2026-40477` (9.0);
- `CVE-2026-40478` (9.0).

Статус: **исправлена обновлением Thymeleaf (в составе Spring Boot).**

## Шаг 7. Обновление зависимостей и повторная проверка

Первое контрольное исправление:

`dom4j 1.6.1 -> dom4j 2.1.4`

Дополнительно были обновлены:

- Spring Boot;
- Spring Framework;
- Tomcat;
- связанные транзитивные зависимости.

После обновления:

- проект собирается;
- тесты проходят;
- SCA проходит;
- SBOM создаётся;
- блокирующих CVE с порогом `CVSS >= 7.0` в итоговой проверке нет.

### Сравнение до и после

| Состояние | Результат |
|---|---|
| До исправлений | Dependency-Check обнаруживает High/Critical CVE, сборка блокируется |
| После исправления dom4j | контрольная CVE `CVE-2020-10683` устранена |
| После промежуточных обновлений | остаются CVE Spring/Tomcat/Thymeleaf |
| После финального обновления | сборка и SCA успешны |

## Три состояния проверки

В работе подтверждены все три требуемых исхода.

### Findings

Dependency-Check обнаруживает CVE и сборка блокируется.

Примеры:

- №<номер блокирующего конвейера 1>;
- №<номер блокирующего конвейера 2>.

### Technical failure

При проблеме с NVD/API задача завершалась:

`NOT_COMPLETED`

Технический сбой не трактовался как чистый результат.

### Successful

Итоговый конвейер:

`№<номер итогового успешного конвейера>`

завершился полностью успешно.

SHA итогового коммита:

`<хеш итогового коммита>`

## Контрольные конвейеры

| Конвейер | Результат | Назначение |
|---|---|---|
| №<...> | Blocking | Демонстрация блокировки SCA |
| №<...> | Technical failure | Ошибки работы с NVD/API |
| №<...> | Successful | Итоговая проверка после исправлений |

Итоговый успешный конвейер:

`<ссылка на конвейер>`

## Итог практической работы №3

В рамках работы выполнены:

- построение Maven dependency tree;
- анализ прямых и транзитивных зависимостей;
- OWASP Dependency-Check `12.1.1`;
- HTML и JSON SCA-отчёты;
- обновление базы NVD;
- использование защищённого `NVD_API_KEY`;
- обработка `CLEAN`, `FINDINGS` и `NOT_COMPLETED`;
- блокировка при `CVSS >= 7.0`;
- контрольная уязвимая зависимость;
- исправление `dom4j 1.6.1 -> 2.1.4`;
- обновление Spring/Tomcat/Thymeleaf;
- повторная SCA-проверка;
- CycloneDX SBOM;
- привязка SBOM к SHA коммита;
- SHA256 SBOM;
- сравнение компонентов SBOM с Maven dependency tree;
- сохранение SCA, SBOM и dependency tree в артефактах CI/CD.

Подтверждён полный цикл:

`обнаружение -> блокировка -> исправление -> повторная проверка -> успешный SCA -> SBOM`

---

## Практическая работа 3. Шаг 5. Проверка полноты SBOM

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

### Итог

- Валидация JSON и схемы CycloneDX 1.6 — пройдена.
- Сверка компонентов с деревом Maven (включая транзитивные) — подтверждена.
- Связь контрольной CVE с компонентом и цепочкой включения — задокументирована.