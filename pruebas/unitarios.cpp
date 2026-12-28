// Tests unitarios de libsslmac.
// Léelos de arriba abajo: van de lo más simple a lo más completo.
// Cada PRUEBA comprueba una sola cosa de la librería.
#include <stddef.h>
#include <stdio.h>
#include <cstring>
#include <algorithm>
#include <string>
#include "libsslmac.h"

// ---------------------------------------------------------------- utilidades
static int total = 0, fallos = 0;

// Compara lo obtenido con lo esperado y lo muestra por pantalla
template <class T>
static void comprueba(const char *nombre, const T &obtenido, const T &esperado) {
  total++;
  bool ok = obtenido == esperado;
  if (!ok) fallos++;
  printf("  %s  %s\n", ok ? "OK   " : "FALLO", nombre);
}
static void grupo(const char *nombre) { printf("\n%s\n", nombre); }

// La librería pide unsigned char*; esto convierte un std::string
static unsigned char *u(std::string &s) { return (unsigned char*)&s[0]; }

static long preparar(handleCrypto h, std::string alfabeto, std::string clave) {
  return sslSetParamVigenere(h, u(alfabeto), alfabeto.size(), u(clave), clave.size());
}

// Cifra o descifra. 'capacidad' es el tamaño del destino (se reserva 1 byte más).
// Devuelve el texto resultante; en 'r' deja lo que devolvió la librería.
typedef long (*Operacion)(handleCrypto, const unsigned char*, size_t,
                          unsigned char*, size_t, unsigned char*, size_t);
static std::string aplicar(Operacion op, handleCrypto h, std::string alg,
                           std::string origen, size_t capacidad, long &r) {
  std::string destino(capacidad + 1, '\0');
  r = op(h, u(alg), alg.size(), u(origen), origen.size(), u(destino), capacidad);
  return r < 0 ? "" : destino.substr(0, r);
}

const std::string VIG = "VIGENERE_ALG", MAT = "MATRIX_ALG";

// ---------------------------------------------------------------- funciones auxiliares
static void auxiliares() {
  grupo("cbl_length: longitud sin los espacios del final (campos de COBOL)");
  char a[] = "hola   ", b[] = "hola mundo";
  comprueba("ignora los espacios finales", cbl_length(a, 7), size_t(4));
  comprueba("conserva los espacios interiores", cbl_length(b, 10), size_t(10));
  char sinTerminador[] = {'a', 'b', 'c', 'd'};
  comprueba("no lee más allá de nSource sin terminador", cbl_length(sinTerminador, 4),
            size_t(4));
  comprueba("nSource cero devuelve cero", cbl_length(a, 0), size_t(0));
  comprueba("fuente nula devuelve cero", cbl_length(nullptr, 10), size_t(0));

  grupo("hexToAscii: dos cifras hexadecimales a un carácter");
  comprueba("'5' y '3' dan 'S'", (int)hexToAscii('5', '3'), (int)'S');
  comprueba("'0' y '0' dan 0", (int)hexToAscii('0', '0'), 0);
  // Regresión del error 12 de la revisión: con char con signo los valores
  // > 127 se truncaban; el retorno unsigned char y la comprobación de
  // «stop» de strtol lo evitan sin depender de -funsigned-char.
  comprueba("valores de más de 127 no se truncan: 'f' y 'f' dan 255",
            (int)hexToAscii('f', 'f'), 255);
  comprueba("cifras en minúscula: 'a' y '1' dan 161",
            (int)hexToAscii('a', '1'), 161);
  comprueba("cifra no hexadecimal: 'z' y 'z' dan 0", (int)hexToAscii('z', 'z'), 0);
  comprueba("cifra no hexadecimal en el segundo: '5' y 'z' dan 0",
            (int)hexToAscii('5', 'z'), 0);

  grupo("Códigos de error: el rango real que documenta la cabecera");
  comprueba("primer código SSL es -200001", (long)_LIBSSL_ERRCOD_001, -200001L);
  comprueba("último código SSL es -200024", (long)_LIBSSL_ERRCOD_024, -200024L);
}

// ---------------------------------------------------------------- nombres de algoritmo
static void nombresAlgoritmo() {
  grupo("Algoritmo: nombres desconocidos de 127, 128 y 129 bytes");
  handleCrypto h = sslCryptoNew();
  long r;

  std::string corto(127, 'A'), exacto(128, 'A'), largo(129, 'A');
  std::string exactoConNulo = exacto + '\0';
  aplicar(sslEncrypt, h, corto, "hola", 4, r);
  comprueba("cifrar algoritmo de 127: -200010", r, -200010L);
  aplicar(sslEncrypt, h, exacto, "hola", 4, r);
  comprueba("cifrar algoritmo de 128: -200010", r, -200010L);
  aplicar(sslEncrypt, h, exactoConNulo, "hola", 4, r);
  comprueba("cifrar 128 caracteres y el terminador: -200010", r, -200010L);
  aplicar(sslEncrypt, h, largo, "hola", 4, r);
  comprueba("cifrar algoritmo de 129: -200010", r, -200010L);
  aplicar(sslDecrypt, h, corto, "hola", 4, r);
  comprueba("descifrar algoritmo de 127: -200017", r, -200017L);
  aplicar(sslDecrypt, h, exacto, "hola", 4, r);
  comprueba("descifrar algoritmo de 128: -200017", r, -200017L);
  aplicar(sslDecrypt, h, exactoConNulo, "hola", 4, r);
  comprueba("descifrar 128 caracteres y el terminador: -200017", r, -200017L);
  aplicar(sslDecrypt, h, largo, "hola", 4, r);
  comprueba("descifrar algoritmo de 129: -200017", r, -200017L);

  preparar(h, "", "abraxas");
  std::string conRelleno127 = VIG + std::string(127 - VIG.size(), ' ');
  std::string conRelleno128 = VIG + std::string(128 - VIG.size(), ' ');
  std::string conRelleno129 = VIG + std::string(129 - VIG.size(), ' ');
  comprueba("un nombre válido con relleno de 127 se cifra",
            aplicar(sslEncrypt, h, conRelleno127, "Te", 10, r), std::string("t5"));
  comprueba("un nombre válido con relleno de 127 se descifra",
            aplicar(sslDecrypt, h, conRelleno127, "t5", 10, r), std::string("Te"));
  comprueba("un nombre válido con relleno de 128 se cifra",
            aplicar(sslEncrypt, h, conRelleno128, "Te", 10, r), std::string("t5"));
  comprueba("un nombre válido con relleno de 128 se descifra",
            aplicar(sslDecrypt, h, conRelleno128, "t5", 10, r), std::string("Te"));
  comprueba("un nombre válido con relleno de 129 se cifra",
            aplicar(sslEncrypt, h, conRelleno129, "Te", 10, r), std::string("t5"));
  comprueba("un nombre válido con relleno de 129 se descifra",
            aplicar(sslDecrypt, h, conRelleno129, "t5", 10, r), std::string("Te"));
  sslCryptoFree(&h);
}

// ---------------------------------------------------------------- VIGENERE
static void vigenere() {
  handleCrypto h = sslCryptoNew();
  long r;

  grupo("Vigenère: preparación");
  comprueba("devuelve la longitud de la clave", preparar(h, "", "abraxas"), 7L);
  comprueba("clave de menos de 6: error -200002", preparar(h, "", "abcde"), -200002L);
  comprueba("clave fuera del alfabeto: error -200004", preparar(h, "", "abc def"), -200004L);
  comprueba("alfabeto con repetidos: error -200003", preparar(h, "aabcdef", "abcdef"), -200003L);
  comprueba("alfabeto de 255: error -200001", preparar(h, std::string(255, 'a'), "aaaaaa"), -200001L);
  sslCryptoFree(&h);

  grupo("Vigenère: cifrado");
  h = sslCryptoNew();
  preparar(h, "", "abraxas");
  comprueba("'Te' se convierte en 't5'", aplicar(sslEncrypt, h, VIG, "Te", 10, r), std::string("t5"));
  comprueba("texto conocido", aplicar(sslEncrypt, h, VIG, "Texto a encriptar", 40, r),
            std::string("t5VAS . 5L2V8OA1P"));
  comprueba("descifrar recupera el texto", aplicar(sslDecrypt, h, VIG, "t5VAS . 5L2V8OA1P", 40, r),
            std::string("Texto a encriptar"));
  comprueba("lo que no está en el alfabeto no cambia", aplicar(sslEncrypt, h, VIG, " ,;?", 10, r),
            std::string(" ,;?"));
  std::string cEspacios = aplicar(sslEncrypt, h, VIG, "hola   ", 10, r);
  comprueba("al cifrar no cuenta los espacios finales", r, 4L);
  comprueba("el cifrado contiene solo el texto útil", cEspacios,
            std::string("7*J0"));
  comprueba("el round-trip recupera el texto útil",
            aplicar(sslDecrypt, h, VIG, cEspacios, 10, r), std::string("hola"));
  sslCryptoFree(&h);

  grupo("Vigenère: alfabeto propio");
  h = sslCryptoNew();
  preparar(h, "abcdefghij", "bbbbbb");              // 'b' avanza 1 puesto
  comprueba("el último carácter cuenta: 'j' pasa a 'a'",
            aplicar(sslEncrypt, h, VIG, "ij", 10, r), std::string("ja"));
  sslCryptoFree(&h);
  h = sslCryptoNew();
  preparar(h, " abcdefghijklmnopqrstuvwxyz", "aaaaaa");
  std::string c = aplicar(sslEncrypt, h, VIG, "abcdez", 10, r);
  comprueba("con espacio en el alfabeto, 'z' se cifra como ' '", c, std::string("bcdef "));
  comprueba("y al descifrar no se pierde", aplicar(sslDecrypt, h, VIG, c, 10, r), std::string("abcdez"));
  sslCryptoFree(&h);
}

// ---------------------------------------------------------------- MATRIX
static void matrices() {
  handleCrypto h = sslCryptoNew();
  long r;
  std::string m = "0002000000030001";   // posiciones 2, 0, 3, 1

  grupo("Matriz: cargar una matriz propia");
  comprueba("16 caracteres son 4 posiciones", sslUseMatrix(h, u(m), m.size()), 4L);
  comprueba("'HOLA' se desordena como 'OAHL'", aplicar(sslEncrypt, h, MAT, "HOLA", 4, r), std::string("OAHL"));
  comprueba("descifrar recupera 'HOLA'", aplicar(sslDecrypt, h, MAT, "OAHL", 4, r), std::string("HOLA"));
  aplicar(sslEncrypt, h, MAT, "HOL", 4, r);
  comprueba("texto de otro tamaño: error -200022", r, -200022L);
  sslCryptoFree(&h);

  grupo("Matriz: generarla");
  h = sslCryptoNew();
  const int n = 50;
  std::string g(4 * n + 1, '\0');
  comprueba("devuelve 4*n caracteres", sslGenerateMatrix(h, n, u(g)), (long)(4 * n));
  std::string vistas(n, '.');
  for (int i = 0; i < n; i++) {
    int p = std::stoi(g.substr(4 * i, 4));
    if (p >= 0 && p < n) vistas[p] = 'x';
  }
  comprueba("cada posición aparece una sola vez", vistas, std::string(n, 'x'));

  handleCrypto h2 = sslCryptoNew();
  sslUseMatrix(h2, u(g), 4 * n);
  std::string texto(n, 'a');
  for (int i = 0; i < n; i++) texto[i] = 'A' + i % 26;
  std::string c = aplicar(sslEncrypt, h, MAT, texto, n, r);
  comprueba("otro objeto con la misma matriz descifra", aplicar(sslDecrypt, h2, MAT, c, n, r), texto);
  std::string a = c, b = texto;
  std::sort(a.begin(), a.end()); std::sort(b.begin(), b.end());
  comprueba("solo desordena: las letras son las mismas", a, b);

  comprueba("generar demasiado grande: error -200005", sslGenerateMatrix(h, 40000, u(g)), -200005L);
  std::string larga(40000, '0');
  comprueba("cargar demasiado grande: error -200006", sslUseMatrix(h, u(larga), larga.size()), -200006L);
  sslCryptoFree(&h);
  sslCryptoFree(&h2);
}

static long cargar(handleCrypto h, std::string m) { return sslUseMatrix(h, u(m), m.size()); }

static void matricesMalas() {
  handleCrypto h = sslCryptoNew();
  long r;
  grupo("Matriz: se rechaza si está mal (-200023)");
  comprueba("posición que no existe", cargar(h, "0000000100029999"), -200023L);
  comprueba("posición igual al tamaño", cargar(h, "0000000100020004"), -200023L);
  comprueba("posición repetida", cargar(h, "0000000100010002"), -200023L);
  comprueba("algo que no es un número", cargar(h, "00000001000x0002"), -200023L);
  comprueba("número negativo", cargar(h, "000000010002  -1"), -200023L);
  comprueba("longitud que no es múltiplo de 4", cargar(h, "000000010"), -200023L);
  comprueba("matriz vacía", cargar(h, ""), -200023L);
  cargar(h, "0002000000030001");
  cargar(h, "9999");
  aplicar(sslEncrypt, h, MAT, "HOLA", 4, r);
  comprueba("tras un rechazo no queda ninguna cargada", r, -200011L);
  sslCryptoFree(&h);
}

// ---------------------------------------------------------------- errores
static void errores() {
  handleCrypto h = sslCryptoNew();
  long r;
  unsigned char x[8] = {0};

  grupo("Errores al cifrar");
  comprueba("sin algoritmo: -200007", sslEncrypt(h, NULL, 0, x, 4, x, 4), -200007L);
  aplicar(sslEncrypt, h, VIG, "", 4, r);       comprueba("sin texto: -200008", r, -200008L);
  aplicar(sslEncrypt, h, VIG, "hola", 0, r);   comprueba("destino de tamaño 0: -200009", r, -200009L);
  aplicar(sslEncrypt, h, "OTRO", "hola", 4, r);comprueba("algoritmo desconocido: -200010", r, -200010L);
  aplicar(sslEncrypt, h, "MATRIX_AL", "hola", 4, r);
  comprueba("nombre truncado: -200010", r, -200010L);
  aplicar(sslEncrypt, h, "MATRIX_ALGX", "hola", 4, r);
  comprueba("nombre con un carácter de más: -200010", r, -200010L);
  std::string matrizConResto = MAT;
  matrizConResto.push_back('\0');
  matrizConResto += "resto";
  aplicar(sslEncrypt, h, matrizConResto, "hola", 4, r);
  comprueba("el terminador acaba el nombre: -200011", r, -200011L);
  aplicar(sslEncrypt, h, MAT, "hola", 4, r);   comprueba("sin matriz: -200011", r, -200011L);
  aplicar(sslEncrypt, h, VIG, "hola", 4, r);   comprueba("Vigenère sin preparar: -200012", r, -200012L);

  grupo("Errores al descifrar");
  comprueba("sin algoritmo: -200014", sslDecrypt(h, NULL, 0, x, 4, x, 4), -200014L);
  aplicar(sslDecrypt, h, VIG, "", 4, r);       comprueba("sin texto: -200015", r, -200015L);
  aplicar(sslDecrypt, h, VIG, "hola", 0, r);   comprueba("destino de tamaño 0: -200016", r, -200016L);
  aplicar(sslDecrypt, h, "OTRO", "hola", 4, r);comprueba("algoritmo desconocido: -200017", r, -200017L);
  aplicar(sslDecrypt, h, "VIGENERE_AL", "hola", 4, r);
  comprueba("nombre truncado: -200017", r, -200017L);
  aplicar(sslDecrypt, h, "VIGENERE_ALGX", "hola", 4, r);
  comprueba("nombre con un carácter de más: -200017", r, -200017L);
  std::string vigenereConResto = VIG;
  vigenereConResto.push_back('\0');
  vigenereConResto += "resto";
  aplicar(sslDecrypt, h, vigenereConResto, "hola", 4, r);
  comprueba("el terminador acaba el nombre: -200018", r, -200018L);
  aplicar(sslDecrypt, h, VIG, "hola", 4, r);   comprueba("Vigenère sin preparar: -200018", r, -200018L);
  aplicar(sslDecrypt, h, MAT, "hola", 4, r);   comprueba("MATRIX sin matriz: -200019", r, -200019L);

  grupo("Errores de tamaño");
  preparar(h, "", "abraxas");
  aplicar(sslEncrypt, h, VIG, "hola", 2, r);   comprueba("no cabe al cifrar: -200013", r, -200013L);
  aplicar(sslDecrypt, h, VIG, "hola", 2, r);   comprueba("no cabe al descifrar: -200020", r, -200020L);
  sslCryptoFree(&h);

  grupo("Límite de 4096");
  h = sslCryptoNew();
  preparar(h, "", "abraxas");
  std::string justo(4096, 'a'), pasado(4097, 'a');
  std::string c = aplicar(sslEncrypt, h, VIG, justo, 4096, r);
  comprueba("texto de 4096 se cifra", r, 4096L);
  comprueba("y se descifra", aplicar(sslDecrypt, h, VIG, c, 4096, r), justo);
  aplicar(sslEncrypt, h, VIG, pasado, 5000, r); comprueba("cifrar 4097: -200013", r, -200013L);
  aplicar(sslDecrypt, h, VIG, pasado, 5000, r); comprueba("descifrar 4097: -200020", r, -200020L);
  std::string m(4 * 4097 + 1, '0');
  comprueba("generar matriz de 4096", sslGenerateMatrix(h, 4096, u(m)), 16384L);
  comprueba("cargar matriz de 4096", sslUseMatrix(h, u(m), 16384), 4096L);
  comprueba("generar 4097: -200005", sslGenerateMatrix(h, 4097, u(m)), -200005L);
  comprueba("cargar 4097: -200006", sslUseMatrix(h, u(m), 4 * 4097), -200006L);
  sslCryptoFree(&h);
}

// ---------------------------------------------------------------- terminador nulo
// Regresión del desbordamiento (error 1 de la revisión): los wrappers
// sslEncrypt/sslDecrypt solo escriben el terminador si cabe en lenTarget.
// Los buffers de este grupo tienen capacidad EXACTAMENTE igual al resultado;
// cualquier escritura fuera de ellos la detecta AddressSanitizer
// (-fsanitize=address), así que conviene correr la suite también con ASan.
static void terminador() {
  handleCrypto h = sslCryptoNew();
  long r;

  grupo("Terminador nulo: capacidad justa (sin desbordamiento)");
  preparar(h, "", "abraxas");

  unsigned char dst[5] = {0};
  r = sslEncrypt(h, (unsigned char *)VIG.c_str(), VIG.size(),
                 (unsigned char *)"abcde", 5, dst, 5);
  comprueba("cifrar en buffer justo: devuelve 5", r, 5L);

  unsigned char src[5];
  memcpy(src, dst, 5);
  unsigned char vuelta[5] = {0};
  r = sslDecrypt(h, (unsigned char *)VIG.c_str(), VIG.size(), src, 5, vuelta, 5);
  comprueba("descifrar en buffer justo: devuelve 5", r, 5L);
  comprueba("el round-trip recupera 'abcde'", std::string((char *)vuelta, 5),
            std::string("abcde"));

  grupo("Terminador nulo: con espacio sí se escribe");
  unsigned char conSpace[10];
  memset(conSpace, 0xFF, sizeof(conSpace));
  r = sslEncrypt(h, (unsigned char *)VIG.c_str(), VIG.size(),
                 (unsigned char *)"Te", 2, conSpace, 10);
  comprueba("cifrar 'Te' con capacidad 10: devuelve 2", r, 2L);
  comprueba("el terminador queda en la posición 2", conSpace[2],
            (unsigned char)0);

  grupo("MATRIX_ALG: capacidad justa, sin terminador");
  sslUseMatrix(h, (unsigned char *)"0002000000030001", 16);
  unsigned char mat[4] = {0};
  r = sslEncrypt(h, (unsigned char *)MAT.c_str(), MAT.size(),
                 (unsigned char *)"HOLA", 4, mat, 4);
  comprueba("cifrar 'HOLA' con capacidad 4: devuelve 4", r, 4L);
  comprueba("la permutación ocupa los 4 bytes", std::string((char *)mat, 4),
            std::string("OAHL"));

  sslCryptoFree(&h);
}

// ---------------------------------------------------------------- fugas de memoria
// Regresión del error 3 de la revisión: GenerateRandomMatrix, Encrypt y
// Decrypt reservaban memoria con malloc y no la liberaban; SetParamVigenere
// duplicaba la tabla Vigenère en cada llamada y ~clsCrypto() no la liberaba.
// Las fugas las detecta AddressSanitizer (-fsanitize=address), así que conviene
// correr la suite también con make unit-asan.
static void fugas() {
  handleCrypto h = sslCryptoNew();
  long r;

  grupo("Fugas: reconfigurar Vigenère varias veces");
  preparar(h, "", "abraxas");
  comprueba("primera preparación: 'Te' se cifra como 't5'",
            aplicar(sslEncrypt, h, VIG, "Te", 10, r), std::string("t5"));
  preparar(h, "abcdefghij", "bbbbbb"); // reasigna la tabla (antes fugaba la anterior)
  comprueba("tras reconfigurar, el alfabeto propio cifra 'ij' como 'ja'",
            aplicar(sslEncrypt, h, VIG, "ij", 10, r), std::string("ja"));
  preparar(h, "", "otrapalabra"); // lenAlphabet 0 vuelve al alfabeto por defecto
  std::string c = aplicar(sslEncrypt, h, VIG, "Te", 10, r);
  comprueba("tras reconfigurar, el round-trip recupera el texto",
            aplicar(sslDecrypt, h, VIG, c, 10, r), std::string("Te"));

  grupo("Fugas: una preparación fallida no corrompe el estado anterior");
  comprueba("clave con carácter fuera del alfabeto: -200004",
            preparar(h, "", "abc def"), -200004L);
  std::string c2 = aplicar(sslEncrypt, h, VIG, "Te", 10, r);
  comprueba("la preparación anterior sigue funcionando",
            aplicar(sslDecrypt, h, VIG, c2, 10, r), std::string("Te"));

  grupo("Fugas: generar matrices repetidas");
  const int n = 50;
  std::string g(4 * n + 1, '\0');
  for (int k = 0; k < 20; k++)
    sslGenerateMatrix(h, n, u(g));
  std::string vistas(n, '.');
  for (int i = 0; i < n; i++) {
    int p = std::stoi(g.substr(4 * i, 4));
    if (p >= 0 && p < n) vistas[p] = 'x';
  }
  comprueba("tras 20 generaciones, la matriz es una permutación válida",
            vistas, std::string(n, 'x'));

  grupo("Fugas: los returns de error de Encrypt/Decrypt no fugan");
  handleCrypto h2 = sslCryptoNew();
  aplicar(sslEncrypt, h2, MAT, "hola", 4, r);
  comprueba("cifrar sin matriz: -200011", r, -200011L);
  aplicar(sslDecrypt, h2, VIG, "hola", 4, r);
  comprueba("descifrar Vigenère sin preparar: -200018", r, -200018L);
  sslCryptoFree(&h2);

  grupo("Fugas: crear y liberar objetos repetidamente");
  for (int k = 0; k < 50; k++) {
    handleCrypto hx = sslCryptoNew();
    preparar(hx, "", "abraxas");
    sslCryptoFree(&hx); // el destructor libera la tabla Vigenère
  }
  handleCrypto h3 = sslCryptoNew();
  aplicar(sslEncrypt, h3, VIG, "Te", 10, r);
  comprueba("un objeto nuevo empieza sin preparar: -200012", r, -200012L);
  sslCryptoFree(&h3);
  sslCryptoFree(&h);
}

// ---------------------------------------------------------------- espacios finales
// Regresión del error 5 de la revisión: Decrypt descartaba los espacios
// finales (cbl_length) mientras Encrypt devolvía la longitud completa, así
// cifrar "abc   " devolvía 7 y descifrarlo devolvía menos: el round-trip no
// reproducía el texto. Ahora Encrypt y Decrypt recortan siempre los espacios
// finales (longitud útil): el round-trip cifrar->descifrar es simétrico.
static void espaciosFinales() {
  handleCrypto h = sslCryptoNew();
  long r;

  grupo("Round-trip Vigenère: los espacios finales se recortan en ambos sentidos");
  preparar(h, "", "abraxas");
  std::string c = aplicar(sslEncrypt, h, VIG, "abc   ", 10, r);
  comprueba("al cifrar se recortan los espacios finales: devuelve 3", r, 3L);
  comprueba("el cifrado contiene solo el texto útil", c, std::string("02A"));
  std::string vuelta = aplicar(sslDecrypt, h, VIG, c, 10, r);
  comprueba("el round-trip recupera el texto útil", vuelta, std::string("abc"));
  comprueba("al descifrar la longitud devuelta también es 3", r, 3L);

  std::string cInt = aplicar(sslEncrypt, h, VIG, "a b  ", 10, r);
  comprueba("los espacios interiores se conservan: devuelve 3", r, 3L);
  comprueba("el round-trip con espacios interiores los conserva",
            aplicar(sslDecrypt, h, VIG, cInt, 10, r), std::string("a b"));

  unsigned char dst[10] = {0};
  r = sslEncrypt(h, (unsigned char *)VIG.c_str(), VIG.size(),
                 (unsigned char *)"   ", 3, dst, 10);
  comprueba("un texto de solo espacios devuelve 0", r, 0L);
  sslCryptoFree(&h);
}

// ---------------------------------------------------------------- matriz sin cargar
// Regresión del error 6 de la revisión: Decrypt con MATRIX_ALG sin matriz
// cargada devolvía -200022 («longitudes distintas de la matriz») en vez de
// -200019 («no hay matriz válida cargada»), y la comprobación de
// m_lenMatrix == -1 del segundo switch era código muerto. Ahora se informa
// -200019 antes de comparar longitudes, también cuando GenerateRandomMatrix
// falló por tamaño (m_lenMatrix == -1).
static void matrizSinCargar() {
  handleCrypto h = sslCryptoNew();
  long r;

  grupo("MATRIX_ALG sin matriz: Decrypt informa -200019");
  aplicar(sslDecrypt, h, MAT, "hola", 4, r);
  comprueba("descifrar sin matriz cargada: -200019 (no -200022)", r, -200019L);
  aplicar(sslEncrypt, h, MAT, "hola", 4, r);
  comprueba("cifrar sin matriz sigue dando -200011", r, -200011L);

  std::string m(4 * 4097 + 1, '0');
  comprueba("generar demasiado grande falla: -200005", sslGenerateMatrix(h, 4097, u(m)), -200005L);
  aplicar(sslDecrypt, h, MAT, "hola", 4, r);
  comprueba("tras una generación fallida (m_lenMatrix -1): -200019", r, -200019L);

  grupo("MATRIX_ALG con matriz: los errores de longitud siguen siendo -200022");
  sslUseMatrix(h, (unsigned char *)"0002000000030001", 16);
  aplicar(sslDecrypt, h, MAT, "HOLA", 8, r);
  comprueba("longitud que no coincide con la matriz: -200022", r, -200022L);
  sslCryptoFree(&h);
}

// ---------------------------------------------------------------- punteros nulos
// Regresión del error 4 de la revisión: sslSetParamVigenere no validaba los
// punteros. Antes, sPassword nula con lenPassword >= 6 segfaultaba y
// sAlphabet nula con lenAlphabet > 0 leía memoria ajena. Ahora devuelve
// -200024 y el estado anterior del objeto se conserva intacto.
static void punterosNulos() {
  handleCrypto h = sslCryptoNew();
  long r;
  std::string clave = "abraxas";

  grupo("Punteros nulos: sslSetParamVigenere valida los punteros");
  comprueba("clave nula con lenPassword 7: -200024",
            sslSetParamVigenere(h, NULL, 0, NULL, 7), -200024L);
  comprueba("alfabeto nulo con lenAlphabet 5: -200024",
            sslSetParamVigenere(h, NULL, 5, u(clave), 7), -200024L);
  comprueba("alfabeto nulo con lenAlphabet 0 sigue siendo válido",
            sslSetParamVigenere(h, NULL, 0, u(clave), 7), 7L);
  comprueba("clave nula y corta: -200002 (se informa la longitud primero)",
            sslSetParamVigenere(h, NULL, 0, NULL, 5), -200002L);

  grupo("Punteros nulos: el estado anterior no se corrompe");
  std::string c = aplicar(sslEncrypt, h, VIG, "Te", 10, r);
  comprueba("tras las llamadas fallidas, la preparación sigue funcionando",
            c, std::string("t5"));
  comprueba("y el descifrado recupera el texto",
            aplicar(sslDecrypt, h, VIG, c, 10, r), std::string("Te"));
  sslCryptoFree(&h);

  h = sslCryptoNew();
  preparar(h, "abcdefghij", "bbbbbb"); // alfabeto propio
  comprueba("clave nula tras configurar el alfabeto propio: -200024",
            sslSetParamVigenere(h, NULL, 0, NULL, 7), -200024L);
  comprueba("el alfabeto propio sigue intacto: 'ij' se cifra como 'ja'",
            aplicar(sslEncrypt, h, VIG, "ij", 10, r), std::string("ja"));
  sslCryptoFree(&h);
}

// ---------------------------------------------------------------- límite interno
// Regresión del error 10 de la revisión: la fuente redefinía los macros del
// sistema _POSIX_ARG_MAX / _POSIX_SSIZE_MAX a 4096. Si alguna cabecera los
// definía antes (valores reales ~9·10^18), el array interno de la matriz
// se volvía gigante y la compilación fallaba según el orden de inclusión.
// Ahora el array interno usa LIBSSL_MAX_LEN (4096), un límite propio de la
// librería: aquí se comprueba que el límite sigue siendo exactamente 4096
// posiciones y 4096 bytes de texto, de punta a punta con MATRIX_ALG.
static void limiteInterno() {
  handleCrypto h = sslCryptoNew();
  long r;

  grupo("Límite interno (LIBSSL_MAX_LEN): matriz y texto de exactamente 4096");
  std::string m(4 * 4096 + 1, '0');
  comprueba("generar matriz de 4096 posiciones", sslGenerateMatrix(h, 4096, u(m)), 16384L);
  std::string texto(4096, 'a');
  std::string c = aplicar(sslEncrypt, h, MAT, texto, 4096, r);
  comprueba("cifrar 4096 bytes con la matriz: devuelve 4096", r, 4096L);
  comprueba("el descifrado recupera el texto", aplicar(sslDecrypt, h, MAT, c, 4096, r), texto);
  sslCryptoFree(&h);
}

// ---------------------------------------------------------------- handle limpio
// Regresión del error 7 de la revisión: sslCryptoFree en la versión no-AIX
// recibía el handle por valor, así que «hCrypto = NULL» no afectaba al
// llamante: este conservaba un puntero colgante y reutilizarlo tras liberar
// era un uso-after-free silencioso. Ahora la firma recibe handleCrypto*
// (coherente con la variante AIX), libera el objeto y pone el handle a NULL.
static void handleLimpio() {
  grupo("sslCryptoFree: el handle queda a NULL tras liberar");
  handleCrypto h = sslCryptoNew();
  preparar(h, "", "abraxas");
  sslCryptoFree(&h);
  comprueba("tras sslCryptoFree el handle es NULL", h == NULL, true);
  sslCryptoFree(&h);
  comprueba("liberar de nuevo un handle ya liberado no falla (sigue NULL)",
            h == NULL, true);
  handleCrypto *p = &h;
  sslCryptoFree(p);
  comprueba("liberar a través de un puntero al handle deja el handle a NULL",
            h == NULL, true);
}

int main() {
  auxiliares();
  vigenere();
  matrices();
  matricesMalas();
  nombresAlgoritmo();
  errores();
  terminador();
  fugas();
  espaciosFinales();
  matrizSinCargar();
  punterosNulos();
  limiteInterno();
  handleLimpio();
  printf("\n%d pruebas, %d fallos\n", total, fallos);
  return fallos ? 1 : 0;
}
