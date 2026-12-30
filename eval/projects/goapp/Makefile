.PHONY: build test image

build:
	go build -o dist/linkshelf ./cmd/linkshelf

test:
	go vet ./...
	go test ./...

# The image holds only the static binary and the default settings.
image:
	CGO_ENABLED=0 GOOS=linux go build -o dist/linkshelf-linux ./cmd/linkshelf
	docker build -t $(IMAGE) .
IMAGE ?= linkshelf:dev
