# ================================================================
# ETHIOPIAN AGRI-TECH IoT SECURITY — C++ Build System
# ENSA Cybersecurity Project
# ================================================================

CXX      := g++
CXXFLAGS := -std=c++17 -Wall -Wextra -O2 -I include
TARGET   := build/ensa_gateway

SRCS := src/gateway_security.cpp
OBJS := $(SRCS:src/%.cpp=build/%.o)

.PHONY: all clean run

all: build $(TARGET)

build:
	mkdir -p build

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $^
	@echo "  [ENSA] Build successful: $(TARGET)"

build/%.o: src/%.cpp
	$(CXX) $(CXXFLAGS) -c -o $@ $<

run: all
	./$(TARGET)

clean:
	rm -rf build/
	@echo "  [ENSA] Build directory cleaned."

help:
	@echo ""
	@echo "  ENSA Ethiopian Agri-Tech IoT Security — C++ Build"
	@echo "  ──────────────────────────────────────────────────"
	@echo "  make        — Build the gateway processor"
	@echo "  make run    — Build and run the demo"
	@echo "  make clean  — Remove build artifacts"
	@echo ""
