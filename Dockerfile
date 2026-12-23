FROM ubuntu:22.04 AS cpp-build
RUN apt-get update && apt-get install -y --no-install-recommends cmake g++ make \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /workspace
COPY CMakeLists.txt ./
COPY include ./include
COPY src ./src
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
    && cmake --build build --target dpi_engine --parallel 2

FROM maven:3.9-eclipse-temurin-17 AS java-build
WORKDIR /workspace
COPY backend/spring-api/pom.xml ./
COPY backend/spring-api/src/main ./src/main
COPY frontend/dashboard/index.html frontend/dashboard/app.js frontend/dashboard/styles.css ./src/main/resources/static/
RUN mvn -B -q -DskipTests package

FROM eclipse-temurin:17-jre-jammy
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends curl libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 analyzer \
    && useradd --uid 10001 --gid analyzer --no-create-home --shell /usr/sbin/nologin analyzer \
    && install -d -m 0700 -o analyzer -g analyzer /app/runtime

COPY --from=cpp-build /workspace/build/dpi_engine ./dpi_engine
COPY --from=java-build /workspace/target/spring-api-*.jar ./app.jar
COPY test_dpi.pcap docker/start.sh ./
RUN chmod 0555 dpi_engine && chmod 0444 app.jar test_dpi.pcap start.sh

ENV SPRING_PROFILES_ACTIVE=docker PORT=8080
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=90s --retries=3 \
    CMD curl --noproxy '*' -fsS --max-time 4 "http://127.0.0.1:${PORT}/api/ready" || exit 1
ENTRYPOINT ["/bin/sh", "/app/start.sh"]
