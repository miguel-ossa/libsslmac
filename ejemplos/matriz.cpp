// Ejemplo: generar una matriz, guardarla en un fichero y reutilizarla
#include <stdio.h>
#include <string>
#include <fstream>
#include "libsslmac.h"

int main() {
  unsigned char alg[] = "MATRIX_ALG";
  std::string texto = "Reunion el lunes a las 9";
  const int n = 32;                 // tamaño de la matriz (máximo 4096)
  texto.resize(n, ' ');             // el texto debe medir exactamente n

  // 1. Generar la matriz y guardarla
  unsigned char matriz[4 * n + 1] = {0};
  handleCrypto h1 = sslCryptoNew();
  long largo = sslGenerateMatrix(h1, n, matriz);      // devuelve 4*n
  std::ofstream("matriz.key") << matriz;

  // 2. Cifrar
  unsigned char cifrado[n + 1] = {0};
  sslEncrypt(h1, alg, 10, (unsigned char*)texto.data(), n, cifrado, n);
  sslCryptoFree(&h1);

  // 3. En otro momento: leer la matriz y descifrar
  std::string guardada;
  std::ifstream("matriz.key") >> guardada;
  handleCrypto h2 = sslCryptoNew();
  long posiciones = sslUseMatrix(h2, (unsigned char*)guardada.data(), guardada.size());
  unsigned char claro[n + 1] = {0};
  sslDecrypt(h2, alg, 10, cifrado, n, claro, n);
  sslCryptoFree(&h2);

  printf("Matriz (%ld caracteres, %ld posiciones): %s\n", largo, posiciones, matriz);
  printf("Cifrado:    [%s]\n", cifrado);
  printf("Descifrado: [%s]\n", claro);
  return 0;
}
