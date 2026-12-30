FROM scratch
COPY dist/linkshelf-linux /linkshelf
COPY config.json /config.json
ENTRYPOINT ["/linkshelf", "-config", "/config.json", "serve"]
