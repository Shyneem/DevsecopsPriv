FROM docker:27.5.1-cli AS docker-client

FROM jenkins/jenkins:2.580.3-lts-jdk21 AS runtime

USER root
RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates python3 python3-pip \
    && rm -rf /var/lib/apt/lists/*

COPY --from=docker-client /usr/local/bin/docker /usr/local/bin/docker

USER 1000:1000
RUN jenkins-plugin-cli --plugins \
    git \
    workflow-aggregator \
    docker-workflow \
    credentials-binding \
    htmlpublisher \
    pipeline-stage-view

EXPOSE 8080 50000
