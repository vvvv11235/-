\# Журнал находок безопасности



\## F-01. Уязвимая зависимость dom4j 1.6.1



\- \*\*ID\*\*: CVE-2018-1000632 (и связанные XXE CVE для dom4j 1.6.1)

\- \*\*Компонент\*\*: dom4j:dom4j:1.6.1 (compile), транзитивно xml-apis:xml-apis:1.0.b2

\- \*\*Уровень и источник оценки\*\*: High, OWASP Dependency-Check (CVSS >= 7)

\- \*\*Место\*\*: pom.xml, зависимость dom4j

\- \*\*Условия воспроизведения\*\*: mvnw clean verify, отчёт target/dependency-check/dependency-check-report.json

\- \*\*Решение\*\*: обновить dom4j до 2.1.4+ либо заменить парсер на безопасный с отключёнными DTD

\- \*\*Исправляющий коммит\*\*: (будет на Шаге 2)

\- \*\*Статус\*\*: подтверждена



\## F-02. Уязвимости Spring Framework 6.2.9 (spring-core, spring-web)



\- \*\*ID\*\*: CVE-2026-47884 (9.8), CVE-2026-59313 (9.8), CVE-2026-41855 (9.8), CVE-2026-47892 (9.8), CVE-2026-47891 (9.8), CVE-2026-47890 (9.8), CVE-2026-59283 (9.1) и др.

\- \*\*Компонент\*\*: org.springframework:spring-core:6.2.9, org.springframework:spring-web:6.2.9 (compile)

\- \*\*Уровень и источник\*\*: Critical/High, OWASP Dependency-Check (CVSS 7.5–9.8)

\- \*\*Условия воспроизведения\*\*: mvnw clean verify, отчёт target/dependency-check/dependency-check-report.json

\- \*\*Решение\*\*: обновить Spring Framework/Spring Boot до версии без данных CVE

\- \*\*Статус\*\*: подтверждена



\## F-03. Уязвимости Spring Boot 3.5.4 (стартеры)



\- \*\*ID\*\*: CVE-2026-40974 (9.8), CVE-2026-40971 (9.1), CVE-2026-22733 (8.1), CVE-2026-22731 (8.1) и др.

\- \*\*Компонент\*\*: spring-boot-starter-web:3.5.4, spring-boot-starter-thymeleaf:3.5.4 и др.

\- \*\*Уровень/источник\*\*: High/Critical, OWASP Dependency-Check

\- \*\*Условия воспроизведения\*\*: mvnw clean verify

\- \*\*Решение\*\*: обновить Spring Boot до актуальной версии

\- \*\*Статус\*\*: подтверждена



\## F-04. Уязвимости Thymeleaf 3.1.3.RELEASE



\- \*\*ID\*\*: CVE-2026-40477 (9.0), CVE-2026-40478 (9.0)

\- \*\*Компонент\*\*: org.thymeleaf:thymeleaf:3.1.3.RELEASE

\- \*\*Уровень/источник\*\*: Critical, OWASP Dependency-Check

\- \*\*Решение\*\*: обновить Thymeleaf (в составе Spring Boot)

\- \*\*Статус\*\*: подтверждена



\## F-05. Уязвимости Tomcat Embed Core 10.1.43



\- \*\*ID\*\*: CVE-2026-65905 (9.8), CVE-2026-43512 (9.8), CVE-2026-41293 (9.8), CVE-2025-55754 (9.6), CVE-2026-29145 (9.1), CVE-2026-55276 (9.1), CVE-2026-43515 (9.1), CVE-2026-53434 (9.1), CVE-2026-65182 (9.1), CVE-2025-66614 (9.1), CVE-2026-68525 (9.1), CVE-2026-59083 (9.1), CVE-2026-59084 (9.1) и др.

\- \*\*Компонент\*\*: org.apache.tomcat.embed:tomcat-embed-core:10.1.43

\- \*\*Уровень/источник\*\*: Critical/High, OWASP Dependency-Check

\- \*\*Решение\*\*: обновить Tomcat (в составе Spring Boot)

\- \*\*Статус\*\*: подтверждена

