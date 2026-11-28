BUILD_DIR := build

.PHONY: all configure build test clean doctor demos

all: build

configure:
	cmake -S . -B $(BUILD_DIR)

build: configure
	cmake --build $(BUILD_DIR) -j4

test: build
	ctest --test-dir $(BUILD_DIR) --output-on-failure

doctor: build
	./$(BUILD_DIR)/bugbuster doctor

demos: build
	./$(BUILD_DIR)/bugbuster demos list

clean:
	rm -rf $(BUILD_DIR) .bugbuster
