# Course Management

> **Внимание:** проект умышленно уязвим и предназначен **только для локальной учебной среды**.

## Инструкция по запуску

Для запуска приложения локально убедитесь, что установлены Java 17+ и Maven 3+.   
Далее выполните следующие шаги:

1. **Клонирование репозитория**:

```bash
  git clone https://github.com/MatorinFedor/course-management.git
```

2. **Перейдите** в директорию с проектом
3. **Сборка и запуск:** Вы можете запустить напрямую из Maven командой:

```bash
  mvn spring-boot:run
```

Либо собрать jar и запустить:

```bash
  mvn package
  java -jar target/course-management-0.0.1-SNAPSHOT.jar
```

По умолчанию приложение стартует на порту 8080.   
При успешном запуске в консоли появится баннер Spring Boot и сообщение о старте Tomcat.

4. **Доступ к приложению:**  
Откройте браузер и перейдите на http://localhost:8080. Вы увидите простую главную страницу с
   навигацией:
* /login – страница входа.
* /students – список студентов.
* /courses – список курсов.

5. **Docker (опционально):**  
Альтернативно, можно использовать Docker:  
**Сборка образа:**
```bash
  docker build -t courseapp .
```
**Запуск контейнера:**
```bash
  docker run -p 8080:8080 courseapp
```
После этого приложение будет доступно на http://localhost:8080 аналогично.

>**Важно:**   
Проект предназначен для локального запуска. Не размещайте его в общедоступных сетях без устранения уязвимостей!  
Все демонстрационные эксплойты предполагают, что атакующий либо имеет доступ к вашему локальному хосту, либо вы сами
проверяете уязвимость. Вреда реальным системам этот код не нанесёт, если использовать по назначению (в учебной
изолированной среде).

## Навигация

UI: http://localhost:8080  
H2 Console: http://localhost:8080/h2-console (JDBC URL: `jdbc:h2:mem:courseapp`)  
Actuator: http://localhost:8080/actuator

Демо-аккаунты: `teacher/password` (TEACHER), `student/password` (STUDENT)
# Практическая работа №3 — SCA и SBOM

Рабочая ветка: `practice/03-supply-chain`

- Автор: Виктория Климова
- Группа: BAC2402
- Проект: https://gitflic.mtuci.ru/project/v-d-klimova-edu-mtuci-ru/rbpo-practice-01

## Версии инструментов

| Инструмент | Версия |
|---|---|
| JDK | 21 |
| Maven | 3.9.11, Maven Wrapper 3.3.2 |
| Spring Boot | 4.1.4 |
| OWASP Dependency-Check | 13.1.0 |
| CycloneDX Maven Plugin | 2.9.3 |
| Gitleaks | 8.24.2 |
| Semgrep | 1.120.0 |

## Шаг 1. Анализ состава

Maven dependency tree: `target/dependency-tree.txt`
Команда: `./mvnw -B dependency:tree -DoutputFile=target/dependency-tree.txt`
SCA: OWASP Dependency-Check 13.1.0 (HTML + JSON)

## Шаг 2. База уязвимостей

`NVD_API_KEY` — через защищённую переменную GitFlic CI/CD.
Каталог кэша: `.dependency-check-data`.
Проверены состояния: успешная загрузка, техническая ошибка NVD, повторная успешная проверка.

## Шаг 3. SCA и блокировка

Порог: `CVSS >= 7.0`. Задача `dependency_check_gate` блокирует конвейер.

## Шаг 4. SBOM

CycloneDX 2.9.3, JSON, версия 1.6.
Файлы: `target/sbom/bom.json`, `commit-sha.txt`, `application-version.txt`, `bom-sha256.txt`.

## Шаг 5. Проверка SBOM

`sbom_validate` + `sbom_schema_validate` (CycloneDX 1.6 JSON Schema).

## Шаг 6–7. Находки и исправление

Контрольная зависимость: `dom4j:dom4j:1.6.1` → `org.dom4j:dom4j:2.1.4`.
CVE-2020-10683 устранена. Исправляющий коммит: `<хеш>`.

## Контрольные конвейеры

| Конвейер | Результат | Назначение |
|---|---|---|
| №__ | Blocking | Блокировка SCA |
| №__ | Technical failure | Ошибка NVD/API |
| №__ | Successful | Итоговая проверка |

Итоговый успешный конвейер: `<ссылка>`
Итоговый SHA: `<хеш>`
