
#define CLSCRYPTO_EXPORTS

#include "libsslmac.h"
#include "libsslErrno.h"
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

const int num_algorithms = 2;
// Longitud maxima de texto y de matriz (posiciones)
const int LIBSSL_MAX_LEN = 4096;
// Nombres de algoritmo reconocidos por Encrypt/Decrypt; su comportamiento
// esta documentado en libsslmac.h (sslEncrypt/sslDecrypt).
const char *str_algorithms[] = {"MATRIX_ALG", "VIGENERE_ALG"};
// Alfabeto por defecto de Vigenère (contrato documentado en libsslmac.h,
// sslSetParamVigenere).
const char *str_alphabet_default =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!$%()*+-.";
enum algorithms { MATRIX_ALG, VIGENERE_ALG };

// El límite interno es LIBSSL_MAX_LEN (4096), un valor propio de la
// librería. Antes se redefinían los macros del sistema _POSIX_ARG_MAX /
// _POSIX_SSIZE_MAX a 4096 (error 10 de la revisión): si <unistd.h> los
// definía antes, los valores reales (~9·10^18) convertían el array interno
// en uno gigante y la compilación fallaba según el orden de inclusión.
//
// const char *m_ASCII_alphabet =
// "ABCDEFGHIJKLMN�OPQRSTUVWXYZabcdefghijklmn�opqrstuvwxyz0123456789!#$%&'()*+-./";
// Ejemplo con clave "Nyarlothotep":
/*
const char *str_vigenere[] =
{ "N�OPQRSTUVWXYZabcdefghijklmn�opqrstuvwxyz0123456789
!#$%&'()*+-./ABCDEFGHIJKLM", "yz0123456789
!#$%&'()*+-./ABCDEFGHIJKLMN�OPQRSTUVWXYZabcdefghijklmn�opqrstuvwx",
  "abcdefghijklmn�opqrstuvwxyz0123456789
!#$%&'()*+-./ABCDEFGHIJKLMN�OPQRSTUVWXYZ", "rstuvwxyz0123456789
!#$%&'()*+-./ABCDEFGHIJKLMN�OPQRSTUVWXYZabcdefghijklmn�opq",
  "lmn�opqrstuvwxyz0123456789
!#$%&'()*+-./ABCDEFGHIJKLMN�OPQRSTUVWXYZabcdefghijk", "opqrstuvwxyz0123456789
!#$%&'()*+-./ABCDEFGHIJKLMN�OPQRSTUVWXYZabcdefghijklmn�", "tuvwxyz0123456789
!#$%&'()*+-./ABCDEFGHIJKLMN�OPQRSTUVWXYZabcdefghijklmn�opqrs",
  "hijklmn�opqrstuvwxyz0123456789
!#$%&'()*+-./ABCDEFGHIJKLMN�OPQRSTUVWXYZabcdefg", "opqrstuvwxyz0123456789
!#$%&'()*+-./ABCDEFGHIJKLMN�OPQRSTUVWXYZabcdefghijklmn�", "tuvwxyz0123456789
!#$%&'()*+-./ABCDEFGHIJKLMN�OPQRSTUVWXYZabcdefghijklmn�opqrs",
  "efghijklmn�opqrstuvwxyz0123456789
!#$%&'()*+-./ABCDEFGHIJKLMN�OPQRSTUVWXYZabcd", "pqrstuvwxyz0123456789
!#$%&'()*+-./ABCDEFGHIJKLMN�OPQRSTUVWXYZabcdefghijklmn�o" };
*/
size_t cbl_length(char *sSource, size_t nSource) {

  if (sSource == nullptr || nSource == 0)
    return 0;

  size_t len = 0;

  // Buscar el primer '\0' o agotar los nSource bytes.
  while (len < nSource && sSource[len] != '\0')
    ++len;

  // Eliminar espacios ASCII al final.
  while (len > 0 && sSource[len - 1] == ' ')
    --len;

  return len;
}

/*
 * To convert the hex value 53 to the character 'S':
 * unsigned char returnVal = hexToAscii('5', '3');
 */
unsigned char hexToAscii(char first, char second) {
  char hex[5], *stop;
  hex[0] = '0';
  hex[1] = 'x';
  hex[2] = first;
  hex[3] = second;
  hex[4] = '\0';

  long value = strtol(hex, &stop, 16);

  // Comprobar que las dos cifras son hexadecimales válidas (strtol consume
  // todo el número hasta el terminador) y que el valor cabe en un byte.
  // Si no lo son, se devuelve 0. Con unsigned char el resultado nunca se
  // trunca, sin depender del signo de char del compilador del consumidor.
  if (*stop != '\0' || value < 0 || value > 255)
    return 0;
  return (unsigned char)value;
}

//----------------------------------------------------------------------
class clsCrypto {
private:
  // Matrix
  int m_matrixInts[LIBSSL_MAX_LEN];
  int m_lenMatrix;

  // Vigenere
  int m_vigenere_chars;
  int m_vigenere_rows;
  unsigned char m_ASCII_alphabet[255];
  char **m_arrayVigenere;

  void FreeVigenereTable();

public:
  clsCrypto();
  long SetParamVigenere(unsigned char *sAlphabet, const int lenAlphabet,
                        unsigned char *sPassword, const int lenPassword);
  long GenerateRandomMatrix(const int lenMatrix, unsigned char *sMatrix);
  long UseMatrix(unsigned char *sMatrix, size_t lenMatrix);
  long Encrypt(const unsigned char *sAlgorithm, size_t lenAlgorithm,
               unsigned char *sSource, size_t lenSource, unsigned char *sTarget,
               size_t lenTarget);
  long Decrypt(const unsigned char *sAlgorithm, size_t lenAlgorithm,
               unsigned char *sSource, size_t lenSource, unsigned char *sTarget,
               size_t lenTarget);
  ~clsCrypto(void);
};

// Nota de implementacion - contrato en libsslmac.h (sslCryptoNew).
// El alfabeto por defecto es el documentado en sslSetParamVigenere().
clsCrypto::clsCrypto() {
  m_vigenere_rows = 1;
  m_vigenere_chars = 0;

#ifndef _WIN32
  strcpy((char *)m_ASCII_alphabet, str_alphabet_default);
#else
  strcpy_s((char *)m_ASCII_alphabet, sizeof(m_ASCII_alphabet),
           str_alphabet_default);
#endif
  m_vigenere_chars = strlen((char *)m_ASCII_alphabet);
  m_lenMatrix = 0;
  m_arrayVigenere = nullptr;
}

// Libera la tabla Vigenère (filas y matriz de punteros) si existe.
void clsCrypto::FreeVigenereTable() {
  if (m_arrayVigenere != nullptr) {
    for (int i = 0; i < m_vigenere_rows; i++)
      delete[] m_arrayVigenere[i];
    delete[] m_arrayVigenere;
    m_arrayVigenere = nullptr;
  }
}

// Nota de implementacion - contrato en libsslmac.h (sslSetParamVigenere).
// La tabla Vigenere se construye rotando el alfabeto en la posicion de cada
// caracter de la clave: la fila i es el alfabeto rotado segun sPassword[i].
long clsCrypto::SetParamVigenere(unsigned char *sAlphabet,
                                 const int lenAlphabet,
                                 unsigned char *sPassword,
                                 const int lenPassword) {
  // Validacion de punteros (error 4 de la revision): nunca se lee memoria
  // ajena. Antes, sPassword nula con lenPassword >= 6 segfaultaba y
  // sAlphabet nula con lenAlphabet > 0 leia memoria no valida. Ahora se
  // devuelve -200024; con lenAlphabet 0 el alfabeto nulo sigue siendo
  // valido (usa el alfabeto por defecto).
  if ((lenAlphabet > 0) && (sAlphabet == NULL)) {
    return (_LIBSSL_ERRCOD_024);
  }
  if ((lenPassword >= 6) && (sPassword == NULL)) {
    return (_LIBSSL_ERRCOD_024);
  }
  if ((lenAlphabet > 254) || ((lenAlphabet < 0))) {
    return (_LIBSSL_ERRCOD_001);
  }
  if (lenPassword < 6) {
    return (_LIBSSL_ERRCOD_002);
  }
  // La tabla se construye en buffers temporales y solo se vuelca al objeto
  // si todo es valido: un fallo no corrompe el estado anterior ni deja
  // memoria sin liberar (error 3 de la revisión).
  unsigned char tmpAlphabet[255];
  int tmpChars;
  if (lenAlphabet > 0) {
    memcpy(tmpAlphabet, m_ASCII_alphabet, sizeof(m_ASCII_alphabet));
    tmpChars = m_vigenere_chars;
    for (int i = 0; i < lenAlphabet; i++) {
      for (int j = i + 1; j < lenAlphabet; j++) {
        if (sAlphabet[i] == sAlphabet[j]) {
          return (_LIBSSL_ERRCOD_003);
        }
      }
      tmpAlphabet[i] = sAlphabet[i];
    }
    tmpAlphabet[lenAlphabet] = 0x00;
    tmpChars = lenAlphabet;
  } else {
    // Con lenAlphabet 0 se usa el alfabeto por defecto (contrato de la
    // cabecera), aunque antes se hubiera definido uno propio.
    strcpy((char *)tmpAlphabet, str_alphabet_default);
    tmpChars = (int)strlen(str_alphabet_default);
  }

  char **rows = new char *[lenPassword];
  for (int i = 0; i < lenPassword; i++) {
    rows[i] = new char[tmpChars];
    int idx = 0;
    bool found = false;
    for (; idx < tmpChars; idx++) {
      if (sPassword[i] == tmpAlphabet[idx]) {
        found = true;
        break;
      }
    }
    if (!found) {
      for (int k = 0; k <= i; k++)
        delete[] rows[k];
      delete[] rows;
      return (_LIBSSL_ERRCOD_004);
    }
    int j = 0;
    for (int k = idx; k < tmpChars; k++) {
      rows[i][j++] = tmpAlphabet[k];
    }
    for (int k = 0; k < idx; k++) {
      rows[i][j++] = tmpAlphabet[k];
    }
  }

  // Todo valido: liberar la tabla anterior y volcar la nueva.
  FreeVigenereTable();
  memcpy(m_ASCII_alphabet, tmpAlphabet, sizeof(m_ASCII_alphabet));
  m_vigenere_chars = tmpChars;
  m_arrayVigenere = rows;
  m_vigenere_rows = lenPassword;

  return ((long)m_vigenere_rows);
}

// Nota de implementacion - contrato en libsslmac.h (sslGenerateMatrix).
// La permutacion se genera con rand() sembrado por time() (POSIX) o con
// semilla fija (Windows, para pruebas reproducibles). No es criptografica.
long clsCrypto::GenerateRandomMatrix(const int lenMatrix,
                                     unsigned char *sMatrix) {
  if (lenMatrix > LIBSSL_MAX_LEN) {
    m_lenMatrix = -1;
    return (_LIBSSL_ERRCOD_005);
  }

  int number = 0;
  bool found = false;

  m_lenMatrix = lenMatrix;

#ifndef _WIN32
  srand(time(NULL));
#else
  srand(1000);
#endif

  for (int i = 0; i < m_lenMatrix; i++) {
    do {
      found = false;
      number = (int)(rand() % m_lenMatrix);
      for (int j = 0; j < i; j++) {
        if (m_matrixInts[j] == number) {
          found = true;
          break;
        }
      }
    } while (found);
    m_matrixInts[i] = number;
  }
  // Componer el string con la matriz para COBOL directamente en sMatrix
  // (antes se hacia con un malloc de 4*n+1 que nunca se liberaba).
  // sMatrix debe reservar 4*n+1 bytes: cada posicion ocupa 4 digitos y el
  // ultimo snprintf escribe ademas un nulo en la posicion 4*n.
  for (int i = 0; i < m_lenMatrix; i++) {
    snprintf((char *)sMatrix + i * 4, 5, "%04d", m_matrixInts[i]);
  }

  return ((long)m_lenMatrix * 4);
}

// Nota de implementacion - contrato en libsslmac.h (sslUseMatrix).
// Validacion: lenMatrix multiplo de 4; cada grupo de 4 digitos debe ser una
// posicion en 0..lenMatrix/4-1 sin repetir (permutacion completa).
long clsCrypto::UseMatrix(unsigned char *sMatrix, size_t lenMatrix) {
  if (lenMatrix > 4 * LIBSSL_MAX_LEN) {
    return (_LIBSSL_ERRCOD_006);
  }

  // La matriz debe ser valida: grupos de 4 digitos, con todas las
  // posiciones dentro de rango y sin repetir
  bool valida = (sMatrix != NULL) && (lenMatrix > 0) && (lenMatrix % 4 == 0);
  bool usada[LIBSSL_MAX_LEN] = {false};
  for (size_t i = 0; valida && i < lenMatrix; i += 4) {
    int posicion = 0;
    for (size_t k = i; valida && k < i + 4; k++) {
      if (sMatrix[k] < '0' || sMatrix[k] > '9')
        valida = false;
      else
        posicion = posicion * 10 + (sMatrix[k] - '0');
    }
    if (valida && (posicion >= (int)(lenMatrix / 4) || usada[posicion]))
      valida = false;
    else if (valida)
      usada[posicion] = true;
  }
  if (!valida) {
    m_lenMatrix = 0; // no se deja ninguna matriz cargada
    return (_LIBSSL_ERRCOD_023);
  }

  unsigned char myBridge[5];
  int j = 0;

  for (size_t i = 0; i < lenMatrix; i += 4, ++j) {
    myBridge[0] = sMatrix[i];
    myBridge[1] = sMatrix[i + 1];
    myBridge[2] = sMatrix[i + 2];
    myBridge[3] = sMatrix[i + 3];
    myBridge[4] = 0x00;
    m_matrixInts[j] = atoi((char *)myBridge);
  }
  m_lenMatrix = j;

  return ((long)(m_lenMatrix));
}

// Nota de implementacion - contrato en libsslmac.h (sslEncrypt).
// MATRIX_ALG: myTarget[m_matrixInts[i]] = mySource[i] (aplica la permutacion).
// VIGENERE_ALG: cada caracter se sustituye por el de la misma posicion del
// alfabeto en la fila de la tabla que indica la clave; los caracteres fuera
// del alfabeto se copian sin transformar.
long clsCrypto::Encrypt(const unsigned char *sAlgorithm, size_t lenAlgorithm,
                        unsigned char *sSource, size_t lenSource,
                        unsigned char *sTarget, size_t lenTarget) {
  if (sAlgorithm == NULL) {
    return (_LIBSSL_ERRCOD_007);
  }

  if ((sSource == NULL) || (lenSource < 1)) {
    return (_LIBSSL_ERRCOD_008);
  }

  if (lenSource > LIBSSL_MAX_LEN) {
    return (_LIBSSL_ERRCOD_013);
  }

  if (lenTarget < 1) {
    return (_LIBSSL_ERRCOD_009);
  }

  size_t algorithmLen = cbl_length((char *)sAlgorithm, lenAlgorithm);
  bool swFound = false;
  int idxAlgorithm = 0;
  for (; idxAlgorithm < num_algorithms; idxAlgorithm++) {
    if ((strlen(str_algorithms[idxAlgorithm]) == algorithmLen) &&
        (memcmp(str_algorithms[idxAlgorithm], sAlgorithm, algorithmLen) == 0)) {
      // printf("Encontrado en elemento %d\n", idxAlgorithm);
      swFound = true;
      break;
    }
  }
  if (!swFound) {
    return (_LIBSSL_ERRCOD_010);
  }

  // Buffers locales de tamaño fijo: no hay malloc que liberar (antes se
  // fugaban en cada llamada y en los returns de error del switch).
  unsigned char myTarget[LIBSSL_MAX_LEN];
  unsigned char mySource[LIBSSL_MAX_LEN];

  // char *plaintext;
  int lenEncrypted = 0;
  size_t newLen = 0;

  switch (idxAlgorithm) {
  case MATRIX_ALG:
    if (m_lenMatrix == 0) {
      return (_LIBSSL_ERRCOD_011);
    }
    if ((lenSource != static_cast<size_t>(m_lenMatrix)) ||
        (lenTarget != static_cast<size_t>(m_lenMatrix))) {
      return (_LIBSSL_ERRCOD_022);
    }
    strncpy((char *)mySource, (char *)sSource, m_lenMatrix);
    // mySource = (unsigned char*) _strndup((char*)sSource, m_lenMatrix);
    memset((char *)myTarget, 0x20, LIBSSL_MAX_LEN);
    for (int idxOrigin = 0, idxTarget = 0; idxOrigin < m_lenMatrix;
         idxOrigin++) {
      idxTarget = m_matrixInts[idxOrigin];
      myTarget[idxTarget] = mySource[idxOrigin];
    }
    newLen = lenEncrypted = m_lenMatrix;
    break;
  case VIGENERE_ALG:
    if (m_vigenere_rows == 1) {

      return (_LIBSSL_ERRCOD_012);
    }
    // Longitud útil: se corta en el primer nulo y sin los espacios finales
    // (mismo criterio que Decrypt, error 5 de la revisión: así el round-trip
    // cifrar->descifrar es simétrico y no se pierden los espacios del final).
    size_t myLenSource = cbl_length((char *)sSource, lenSource);
    memset((char *)myTarget, 0x20, LIBSSL_MAX_LEN);
    strncpy((char *)mySource, (char *)sSource, myLenSource);
    // mySource = (unsigned char*) _strndup((char*)sSource, myLenSource);
    int i, j, k = 0;
    bool swFoundVigenere = false;
    for (i = 0; i < (int)myLenSource;
         i++) { // Recorremos uno a uno los caracteres del campo origen
      swFoundVigenere = false;
      for (j = 0; j < m_vigenere_chars;
           j++) { // Recorremos la matriz de caracteres Vigenere
        if (sSource[i] == m_ASCII_alphabet[j]) {
          myTarget[i] = m_arrayVigenere[k][j];
          swFoundVigenere = true;
          break;
        }
      }
      if (!swFoundVigenere) { // Caracter no encontrado; se deja igual
        myTarget[i] = mySource[i];
      }
      k++;
      if (k >= m_vigenere_rows)
        k = 0;
    }
    newLen = lenEncrypted = myLenSource;
    break;
  }

  // Copy encryptation to destination
  memset((char *)sTarget, 0x00, lenTarget);
  if (newLen > lenTarget) {
    return (_LIBSSL_ERRCOD_013);
  } else {
    // char sBridge[3];
    for (int i = 0; i < lenEncrypted; i++) {
      sTarget[i] = myTarget[i];
    }
    // Resto de la cadena encriptada a espacios, a partir del final
    for (long i = newLen; i < (int)lenTarget; i++)
      sTarget[i] = 0x20;

    return ((long)newLen);
  }
}

// Nota de implementacion - contrato en libsslmac.h (sslDecrypt).
// MATRIX_ALG: myTarget[i] = mySource[m_matrixInts[i]] (permutacion inversa).
// VIGENERE_ALG: busqueda inversa de cada caracter en la fila de la tabla que
// indica la clave.
long clsCrypto::Decrypt(const unsigned char *sAlgorithm, size_t lenAlgorithm,
                        unsigned char *sSource, size_t lenSource,
                        unsigned char *sTarget, size_t lenTarget) {
  if (sAlgorithm == NULL) {
    return (_LIBSSL_ERRCOD_014);
  }

  if ((sSource == NULL) || (lenSource < 1)) {
    return (_LIBSSL_ERRCOD_015);
  }

  if (lenSource > LIBSSL_MAX_LEN) {
    return (_LIBSSL_ERRCOD_020);
  }

  if (lenTarget < 1) {
    return (_LIBSSL_ERRCOD_016);
  }

  size_t algorithmLen = cbl_length((char *)sAlgorithm, lenAlgorithm);
  bool swFound = false;
  int idxAlgorithm = 0;
  for (; idxAlgorithm < num_algorithms; idxAlgorithm++) {
    if ((strlen(str_algorithms[idxAlgorithm]) == algorithmLen) &&
        (memcmp(str_algorithms[idxAlgorithm], sAlgorithm, algorithmLen) == 0)) {
      // printf("Encontrado en elemento %d\n", idxAlgorithm);
      swFound = true;
      break;
    }
  }
  if (!swFound) {
    return (_LIBSSL_ERRCOD_017);
  }

  // Buffers locales de tamaño fijo (antes eran malloc que nunca se liberaban).
  unsigned char mySource[LIBSSL_MAX_LEN];
  memset((char *)mySource, 0x20, LIBSSL_MAX_LEN);

  switch (idxAlgorithm) {
  case MATRIX_ALG:
    // Sin matriz válida cargada se informa -200019 («no hay matriz válida
    // cargada») antes de comparar longitudes (error 6 de la revisión: antes
    // caía en -200022, el error equivocado). m_lenMatrix == -1 ocurre cuando
    // GenerateRandomMatrix falla por tamaño; == 0 cuando nunca se cargó.
    if ((m_lenMatrix == 0) || (m_lenMatrix == -1)) {
      return (_LIBSSL_ERRCOD_019);
    }
    if ((lenSource != static_cast<size_t>(m_lenMatrix)) ||
        (lenTarget != static_cast<size_t>(m_lenMatrix))) {
      return (_LIBSSL_ERRCOD_022);
    }
    for (long i = 0; i < (int)lenSource; i++) {
      mySource[i] = sSource[i];
      // temporal
      // printf("%02x ", mySource[i]);
    }
    break;
  case VIGENERE_ALG:
    if (m_vigenere_rows == 1) {

      return (_LIBSSL_ERRCOD_018);
    }
    for (long i = 0; i < (int)lenSource; i++) {
      mySource[i] = sSource[i];
      // temporal
      // printf("%02x ", mySource[i]);
    }
    break;
  }
  char myTarget[LIBSSL_MAX_LEN];

  size_t lenDecrypted = 0;
  switch (idxAlgorithm) {
  case MATRIX_ALG:
    // (La comprobación de m_lenMatrix == -1 de aquí era código muerto: la
    // verificación de longitudes del primer switch ya descarta ese caso
    // antes, con el código correcto -200019; error 6 de la revisión.)
    memset((char *)myTarget, 0x20, LIBSSL_MAX_LEN);

    for (int idxOrigin = 0, idxTarget = 0; idxOrigin < m_lenMatrix;
         idxOrigin++) {
      idxTarget = m_matrixInts[idxOrigin];
      myTarget[idxOrigin] = mySource[idxTarget];
    }
    lenDecrypted = (size_t)m_lenMatrix;
    break;
  case VIGENERE_ALG:
    memset((char *)myTarget, 0x20, LIBSSL_MAX_LEN);

    // temporal
    int i, j, k = 0;
    bool swFoundVigenere = false;
    for (i = 0; i < (int)lenSource;
         i++) { // Recorremos uno a uno los caracteres del campo origen
      swFoundVigenere = false;
      for (j = 0; j < m_vigenere_chars;
           j++) { // Recorremos la matriz de caracteres Vigenere
        if (mySource[i] == m_arrayVigenere[k][j]) {
          myTarget[i] = m_ASCII_alphabet[j];
          swFoundVigenere = true;
          break;
        }
      }
      if (!swFoundVigenere) { // Caracter no encontrado; se deja igual
        myTarget[i] = mySource[i];
      }
      k++;
      if (k >= m_vigenere_rows)
        k = 0;
    }

    // cbl_length recorta los espacios finales sobre el texto ya descifrado;
    // Encrypt aplica el mismo criterio (error 5 de la revisión), de modo que
    // el round-trip cifrar->descifrar es simétrico.
    lenDecrypted = cbl_length(myTarget, lenSource);
    break;
  }

  // Copy encryptation to destination
  memset((char *)sTarget, 0x00, lenTarget);
  if (lenDecrypted > lenTarget) {
    return (_LIBSSL_ERRCOD_020);
  } else {
    strncpy((char *)sTarget, myTarget, lenDecrypted);
    return ((long)lenDecrypted);
  }
}

clsCrypto::~clsCrypto(void) {
  FreeVigenereTable();
}

#ifdef _AIX

//----------------------------------------------------------------------
// Wrapper COBOL
extern "C" {
handleCrypto sslCryptoNew() { return (new clsCrypto()); }
long sslSetParamVigenere(handleCrypto *hCrypto, unsigned char *sAlphabet,
                         const int lenAlphabet, unsigned char *sPassword,
                         const int lenPassword) {
  return ((*hCrypto)->SetParamVigenere(sAlphabet, lenAlphabet, sPassword,
                                       lenPassword));
}
long sslGenerateMatrix(handleCrypto *hCrypto, const int lenMatrix,
                       unsigned char *sMatrix) {
  return ((*hCrypto)->GenerateRandomMatrix(lenMatrix, sMatrix));
}
long sslUseMatrix(handleCrypto *hCrypto, unsigned char *sMatrix,
                  size_t lenMatrix) {
  return ((*hCrypto)->UseMatrix(sMatrix, lenMatrix));
}
long sslEncrypt(handleCrypto *hCrypto, const unsigned char *sAlgorithm,
                size_t lenAlgorithm, unsigned char *sSource, size_t lenSource,
                unsigned char *sTarget, size_t lenTarget) {
  return ((*hCrypto)->Encrypt(sAlgorithm, lenAlgorithm, sSource, lenSource,
                              sTarget, lenTarget));
}
long sslDecrypt(handleCrypto *hCrypto, const unsigned char *sAlgorithm,
                size_t lenAlgorithm, unsigned char *sSource, size_t lenSource,
                unsigned char *sTarget, size_t lenTarget) {
  return ((*hCrypto)->Decrypt(sAlgorithm, lenAlgorithm, sSource, lenSource,
                              sTarget, lenTarget));
}
void sslCryptoFree(handleCrypto *hCrypto) {
  if (hCrypto != NULL) {
    delete *hCrypto; // libera el objeto, no el puntero al puntero
    *hCrypto = NULL; // limpia el handle del llamante
  }
}
} // of extern "C"
#else

extern "C" {

CLSCRYPTO_API handleCrypto sslCryptoNew() { return (new clsCrypto()); }
CLSCRYPTO_API long sslSetParamVigenere(handleCrypto hCrypto,
                                       unsigned char *sAlphabet,
                                       const int lenAlphabet,
                                       unsigned char *sPassword,
                                       const int lenPassword) {
  return (hCrypto->SetParamVigenere(sAlphabet, lenAlphabet, sPassword,
                                    lenPassword));
}
CLSCRYPTO_API long sslGenerateMatrix(handleCrypto hCrypto, const int lenMatrix,
                                     unsigned char *sMatrix) {
  long result = (hCrypto->GenerateRandomMatrix(lenMatrix, sMatrix));
  if (result >= 0)
    sMatrix[result] = 0x0; // en error no se escribe
  return result;
}
CLSCRYPTO_API long sslUseMatrix(handleCrypto hCrypto, unsigned char *sMatrix,
                                size_t lenMatrix) {
  return (hCrypto->UseMatrix(sMatrix, lenMatrix));
}
CLSCRYPTO_API long sslEncrypt(handleCrypto hCrypto,
                              const unsigned char *sAlgorithm,
                              size_t lenAlgorithm, unsigned char *sSource,
                              size_t lenSource, unsigned char *sTarget,
                              size_t lenTarget) {
  long result = hCrypto->Encrypt(sAlgorithm, lenAlgorithm, sSource, lenSource,
                                 sTarget, lenTarget);
  // El terminador solo se escribe si hay espacio: si lenTarget == result,
  // escribirlo seria un desbordamiento de buffer (error 1 de la revision).
  if (result >= 0 && static_cast<size_t>(result) < lenTarget)
    sTarget[result] = 0x0;
  return (result);
}
CLSCRYPTO_API long sslDecrypt(handleCrypto hCrypto,
                              const unsigned char *sAlgorithm,
                              size_t lenAlgorithm, unsigned char *sSource,
                              size_t lenSource, unsigned char *sTarget,
                              size_t lenTarget) {
  long result = hCrypto->Decrypt(sAlgorithm, lenAlgorithm, sSource, lenSource,
                                 sTarget, lenTarget);
  // El terminador solo se escribe si hay espacio (mismo criterio que
  // sslEncrypt: nunca escribir fuera de los lenTarget bytes del buffer).
  if (result >= 0 && static_cast<size_t>(result) < lenTarget)
    sTarget[result] = 0x0;
  return (result);
}
CLSCRYPTO_API void sslCryptoFree(handleCrypto *hCrypto) {
  if (hCrypto != NULL) {
    delete *hCrypto;
    *hCrypto = NULL; // mismo contrato que la variante AIX: el handle queda a NULL
  }
}
}

#endif //_AIX
