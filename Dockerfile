FROM eclipse-temurin:25.0.5.1_2-jre-ubi10-minimal@sha256:f0805a891c26729551234c2e14ee72875bbb43219667d05835b70ab1cb598dad

ARG APP_COMMIT=unknown
ARG APP_VERSION=0.0.1-SNAPSHOT

LABEL org.opencontainers.image.title="course-management" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${APP_COMMIT}" \
      org.opencontainers.image.source="https://gitflic.mtuci.ru/project/v-d-klimova-edu-mtuci-ru/rbpo-practice-01"

WORKDIR /app

COPY --chown=10001:10001 target/course-management-0.0.1-SNAPSHOT.jar /app/app.jar

USER 10001:10001

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/actuator/health || exit 1

ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75.0", "-Djava.io.tmpdir=/tmp", "-jar", "/app/app.jar"]
