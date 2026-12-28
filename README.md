# libsslmac

Librería en C++ para macOS con dos cifrados clásicos: **Vigenère** (sustitución) y **matriz de posiciones** (transposición). Versión portada desde IBM AIX y recreada para propósitos no comerciales.

> **Aviso:** no es cifrado seguro. Sirve para aprender u ocultar texto a simple vista, no para proteger datos sensibles. A pesar del origen del nombre, no usa OpenSSL.

## Requisitos
- macOS con las herramientas de Xcode (`xcode-select --install`).

## Uso
```sh
make            # crea build/libsslmac.dylib (arm64 y x86_64)
make ejemplo    # genera una matriz, cifra y descifra
make unit       # tests unitarios (pruebas/unitarios.cpp)
make unit-asan  # tests unitarios con AddressSanitizer (build-asan/)
make test       # todas las pruebas
make clean
```

Para tu propio programa:
```sh
clang++ -funsigned-char -Ilibsslmac miprograma.cpp build/libsslmac.dylib -Wl,-rpath,$PWD/build -o miprograma
```

## Funciones
| Función | Qué hace |
|---|---|
| `sslCryptoNew()` | Crea un objeto de cifrado |
| `sslSetParamVigenere(h, alfabeto, lenAlfabeto, clave, lenClave)` | Prepara Vigenère (`lenAlfabeto = 0`: alfabeto por defecto) |
| `sslGenerateMatrix(h, n, matriz)` | Genera una matriz de `n` posiciones (`4*n+1` bytes) |
| `sslUseMatrix(h, matriz, 4*n)` | Carga una matriz guardada |
| `sslEncrypt(h, alg, lenAlg, origen, lenOrigen, destino, lenDestino)` | Cifra |
| `sslDecrypt(h, alg, lenAlg, origen, lenOrigen, destino, lenDestino)` | Descifra |
| `sslCryptoFree(&h)` | Libera el objeto y deja el handle a NULL |

`alg` es `"VIGENERE_ALG"` o `"MATRIX_ALG"`.

## Límites
- Máximo 4096 bytes por texto y 4096 posiciones por matriz; por encima devuelve error.
- Solo texto (se corta en el primer byte 0). Las longitudes son bytes: en UTF-8 la `ñ` ocupa 2.
- Un resultado negativo es un error: compruébalo antes de usar la salida.

El manual completo está en `Manual_libsslmac.docx`.

## Cambios respecto a la versión de AIX
- Compila en macOS con `-funsigned-char`.
- Interfaz por valor (`h`), no por puntero (`&h`) como en AIX, salvo `sslCryptoFree`, que recibe `&h` en ambas variantes.
- Corregido el alfabeto propio. Lo cifrado con alfabeto propio en la versión antigua puede no descifrarse con esta.
- Corregida la escritura fuera de memoria cuando una función daba error.
- Corregida la pérdida de caracteres finales con un alfabeto que incluya el espacio.
- Las matrices dañadas o mal escritas se rechazan al cargarlas (-200023).
- Las funciones empiezan por `ssl`: no son los nombres que usaba la versión antigua.
- Corregido un desbordamiento de 1 byte al generar matrices.
- Validados los punteros nulos en `sslSetParamVigenere`: antes, una clave nula con longitud ≥ 6 segfaultaba y un alfabeto nulo con longitud > 0 leía memoria ajena; ahora devuelve -200024. Ningún error deja el objeto en un estado corrupto.
- Cifrar y descifrar con Vigenère recortan siempre los espacios finales: antes, cifrar «abc   » devolvía 7 y descifrarlo perdía los espacios (asimetría); ahora ambos devuelven la longitud útil y el round-trip es simétrico.
- Descifrar con MATRIX_ALG sin matriz cargada devuelve -200019 («no hay matriz válida cargada») en vez del error equivocado -200022; también cubre el caso de una generación de matriz fallida.
- Corregido: `sslCryptoFree` recibía el handle por valor, así que el llamante conservaba un puntero colgante tras liberar (uso-after-free al reutilizarlo). Ahora recibe `&h`, igual que en AIX, libera el objeto y deja el handle a NULL.
- Corregido: la fuente redefinía los macros del sistema `_POSIX_ARG_MAX` / `_POSIX_SSIZE_MAX` a 4096. Si alguna cabecera los definía antes, los valores reales (~9·10^18) hacían gigante el array interno de la matriz y la compilación fallaba según el orden de inclusión. El array interno ahora usa el límite propio de la librería (`LIBSSL_MAX_LEN`, 4096).
- Corregido `hexToAscii`: el comentario de ejemplo decía `hexToString`; ahora la función comprueba las cifras con el `stop` de `strtol` (cifras no hexadecimales devuelven 0) y devuelve `unsigned char`, de modo que valores por encima de 127 no se truncan sin depender de `-funsigned-char` en el consumidor.
- Los comentarios de las secciones de errores de `libsslErrno.h` reflejan el rango real de los códigos (-200001 a -200024 para libsslmac, -100001 a -100020 para libicussl).
