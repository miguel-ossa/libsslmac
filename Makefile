CXX = clang++
CXXFLAGS = -funsigned-char -arch arm64 -arch x86_64 -Wall -Wextra
LIB = build/libsslmac.dylib

all: $(LIB)

$(LIB): libsslmac/libsslmac.cpp libsslmac/libsslmac.h libsslmac/libsslErrno.h
	mkdir -p build
	$(CXX) $(CXXFLAGS) -dynamiclib -install_name @rpath/libsslmac.dylib $< -o $@

build/testLibsslmac: testLibsslmac/main.cpp $(LIB)
	$(CXX) $(CXXFLAGS) -Ilibsslmac $< $(LIB) -Wl,-rpath,@executable_path -o $@

build/unitarios: pruebas/unitarios.cpp $(LIB)
	$(CXX) $(CXXFLAGS) -Ilibsslmac $< $(LIB) -Wl,-rpath,@executable_path -o $@

unit: build/unitarios
	./build/unitarios

# Suite con AddressSanitizer (detecta desbordamientos, como el terminador nulo
# del error 1 de la revisión). Artefactos separados en build-asan/.
ASANFLAGS = -fsanitize=address
build-asan/libsslmac.dylib: libsslmac/libsslmac.cpp libsslmac/libsslmac.h libsslmac/libsslErrno.h
	mkdir -p build-asan
	$(CXX) $(CXXFLAGS) $(ASANFLAGS) -dynamiclib -install_name @rpath/libsslmac.dylib $< -o $@

build-asan/unitarios: pruebas/unitarios.cpp build-asan/libsslmac.dylib
	$(CXX) $(CXXFLAGS) $(ASANFLAGS) -Ilibsslmac $< build-asan/libsslmac.dylib -Wl,-rpath,@executable_path -o $@

unit-asan: build-asan/unitarios
	./build-asan/unitarios

build/matriz: ejemplos/matriz.cpp $(LIB)
	$(CXX) $(CXXFLAGS) -Ilibsslmac $< $(LIB) -Wl,-rpath,@executable_path -o $@

ejemplo: build/matriz
	cd build && ./matriz

test: build/unitarios build/testLibsslmac build/matriz
	./build/unitarios
	./build/testLibsslmac
	cd build && ./matriz

clean:
	rm -rf build build-asan

.PHONY: all unit unit-asan test ejemplo clean
