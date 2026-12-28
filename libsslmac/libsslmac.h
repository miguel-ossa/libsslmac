/**
 * @file libsslmac.h
 * @brief API pública de libsslmac: cifrado/descifrado de texto mediante
 * matriz posicional (MATRIX_ALG) o cifrado Vigenère (VIGENERE_ALG).
 *
 * @section algoritmos Algoritmos
 * - @c MATRIX_ALG: cifrado por permutación posicional. El texto se
 *   permuta según una matriz de @p N posiciones (N máximo 4096).
 *   @p lenSource y @p lenTarget deben ser exactamente @p N. La matriz puede
 *   generarse con sslGenerateMatrix() o cargarse con sslUseMatrix() para
 *   reutilizar una matriz guardada previamente.
 * - @c VIGENERE_ALG: cifrado Vigenère clásico sobre un alfabeto configurable,
 *   con palabra clave de 6 o más caracteres. Solo ASCII: los caracteres fuera
 *   del alfabeto se dejan sin transformar.
 *
 * @section errores Convención de retorno
 * Todas las funciones devuelven una longitud >= 0 en caso de éxito, o un
 * código de error negativo definido en libsslErrno.h
 * (@c _LIBSSL_ERRCOD_xxx, valores de -200001 a -200024).
 *
 * @section limites Límites
 * La longitud máxima de texto y de posiciones de matriz es 4096 bytes
 * (@p LIBSSL_MAX_LEN, definido en la implementación).
 *
 * @warning La matriz de MATRIX_ALG se genera con @c rand(), que no es
 * criptográficamente segura. Use este módulo solo para ofuscación, no para
 * protección real de datos.
 */

#include <stddef.h>
// Los códigos de error de libsslErrno.h forman parte de la interfaz pública.
#ifdef _AIX
#include "../../include/libsslErrno.h" // IWYU pragma: export
#include "../../include/libsslTemplates.h"
#else
#include "libsslErrno.h" // IWYU pragma: export
#endif // _AIX

class clsCrypto;

/** @brief Manipulador opaco de la librería; se crea con sslCryptoNew(). */
typedef clsCrypto *handleCrypto;

/**
 * @brief Longitud útil de un campo estilo COBOL.
 *
 * Recorre @p sSource hasta el primer @c '\\0' o hasta agotar @p nSource
 * bytes, y descarta los espacios ASCII del final.
 *
 * @param sSource Buffer a medir; puede ser NULL.
 * @param nSource Capacidad del buffer en bytes.
 * @return Longitud útil; 0 si @p sSource es NULL o @p nSource es 0.
 */
size_t cbl_length(char *sSource, size_t nSource);

/**
 * @brief Convierte dos cifras hexadecimales en un carácter.
 * @param first  Primera cifra (p. ej. '5').
 * @param second Segunda cifra (p. ej. '3').
 * @return Carácter resultante, en el rango 0..255
 *         (@c hexToAscii('5','3') devuelve 'S'). El tipo @c unsigned char
 *         garantiza que valores por encima de 127 no se truncan ni dependen
 *         del signo de @c char del compilador del consumidor.
 *         Si las cifras no son hexadecimales válidas, devuelve 0.
 */
unsigned char hexToAscii(char first, char second);

#ifdef _AIX
// Wrapper COBOL. Mismo contrato que las funciones extern "C" no AIX
// documentadas más abajo; la diferencia es que aquí todos los handles se
// pasan por puntero (handleCrypto *), mientras en la variante no AIX solo
// sslCryptoFree() recibe puntero (para poder limpiar el handle del llamante).
extern "C" {
//
handleCrypto sslCryptoNew();
long sslSetParamVigenere(handleCrypto *hCrypto, unsigned char *sAlphabet,
                         const int lenAlphabet, unsigned char *sPassword,
                         const int lenPassword);
long sslGenerateMatrix(handleCrypto *hCrypto, const int lenMatrix,
                       unsigned char *sMatrix);
long sslUseMatrix(handleCrypto *hCrypto, unsigned char *sMatrix,
                  size_t lenMatrix);
long sslEncrypt(handleCrypto *hCrypto, const unsigned char *sAlgorithm,
                size_t lenAlgorithm, unsigned char *sSource, size_t lenSource,
                unsigned char *sTarget, size_t lenTarget);
long sslDecrypt(handleCrypto *hCrypto, const unsigned char *sAlgorithm,
                size_t lenAlgorithm, unsigned char *sSource, size_t lenSource,
                unsigned char *sTarget, size_t lenTarget);
void sslCryptoFree(handleCrypto *hCrypto);
}
#else
#ifndef _WIN32
#define CLSCRYPTO_API __attribute__((visibility("default")))
#elif defined(CLSCRYPTO_EXPORTS)
#define CLSCRYPTO_API __declspec(dllexport)
#else
#define CLSCRYPTO_API __declspec(dllimport)
#endif
extern "C" {

/**
 * @brief Crea un objeto criptográfico con los valores por defecto.
 * @return Handle nuevo. Debe liberarse con sslCryptoFree().
 */
CLSCRYPTO_API handleCrypto sslCryptoNew();

/**
 * @brief Establece el alfabeto y la palabra clave para VIGENERE_ALG.
 *
 * Obligatorio antes de cifrar o descifrar con VIGENERE_ALG. El alfabeto
 * por defecto es "A-Z a-z 0-9 !$%()*+-." (70 caracteres).
 *
 * @param hCrypto     Handle válido de sslCryptoNew().
 * @param sAlphabet   Alfabeto personalizado (1..254 caracteres, sin
 *                    repetidos). Solo puede ser NULL con lenAlphabet 0
 *                    (conserva el alfabeto por defecto); con lenAlphabet > 0
 *                    debe ser un puntero válido.
 * @param lenAlphabet Longitud de @p sAlphabet.
 * @param sPassword   Palabra clave; cada carácter debe pertenecer al
 *                    alfabeto en uso. No puede ser NULL cuando lenPassword
 *                    es 6 o más.
 * @param lenPassword Longitud de la palabra clave; mínimo 6.
 * @return Número de filas de la tabla Vigenère (= @p lenPassword).
 * @retval _LIBSSL_ERRCOD_001 Alfabeto fuera de rango (0 < lenAlphabet <= 254).
 * @retval _LIBSSL_ERRCOD_002 Palabra clave demasiado corta (mínimo 6).
 * @retval _LIBSSL_ERRCOD_003 El alfabeto contiene caracteres repetidos.
 * @retval _LIBSSL_ERRCOD_004 Algún carácter de la clave no está en el alfabeto.
 * @retval _LIBSSL_ERRCOD_024 Puntero nulo: @p sAlphabet con lenAlphabet > 0
 *                            o @p sPassword con lenPassword >= 6.
 *
 * @note Ningún error deja el objeto en un estado inconsistente: la tabla
 *       Vigenère se reconstruye de forma transaccional y, si la llamada
 *       falla, el estado anterior se conserva intacto.
 */
CLSCRYPTO_API long sslSetParamVigenere(handleCrypto hCrypto,
                                       unsigned char *sAlphabet,
                                       const int lenAlphabet,
                                       unsigned char *sPassword,
                                       const int lenPassword);

/**
 * @brief Genera una matriz de permutación aleatoria de tamaño @p lenMatrix.
 *
 * Escribe la matriz como @p lenMatrix grupos de 4 dígitos (posiciones
 * 0..lenMatrix-1, cada una exactamente una vez). La salida puede guardarse
 * y recargarse después con sslUseMatrix().
 *
 * @param hCrypto Handle válido de sslCryptoNew().
 * @param lenMatrix Tamaño de la matriz (número de posiciones); máximo
 *                  4096 (LIBSSL_MAX_LEN).
 * @param sMatrix  Buffer de al menos @p lenMatrix * 4 + 1 bytes. En caso de
 *                 éxito se escribe la matriz y un terminador nulo al final.
 * @return 4 * @p lenMatrix (caracteres escritos en @p sMatrix).
 * @retval _LIBSSL_ERRCOD_005 @p lenMatrix mayor que 4096.
 * @note La permutación se genera con @c rand() (sembrado con el tiempo);
 *       no es criptográficamente segura.
 */
CLSCRYPTO_API long sslGenerateMatrix(handleCrypto hCrypto, const int lenMatrix,
                                     unsigned char *sMatrix);

/**
 * @brief Carga una matriz generada o guardada previamente.
 *
 * Útil para reutilizar una matriz entre sesiones: la cadena debe contener
 * @p lenMatrix / 4 grupos de 4 dígitos que formen una permutación válida de
 * las posiciones 0..(@p lenMatrix / 4 - 1).
 *
 * @param hCrypto  Handle válido de sslCryptoNew().
 * @param sMatrix  Cadena con la matriz (solo dígitos).
 * @param lenMatrix Longitud de la cadena; múltiplo de 4 y como máximo
 *                  4 * 4096.
 * @return Número de posiciones de la matriz cargada (@p lenMatrix / 4).
 * @retval _LIBSSL_ERRCOD_006 @p lenMatrix mayor que 4 * 4096.
 * @retval _LIBSSL_ERRCOD_023 La matriz no es una permutación válida.
 */
CLSCRYPTO_API long sslUseMatrix(handleCrypto hCrypto, unsigned char *sMatrix,
                                size_t lenMatrix);

/**
 * @brief Cifra un texto con el algoritmo indicado.
 *
 * - MATRIX_ALG: @p lenSource y @p lenTarget deben ser iguales a la longitud
 *   de la matriz cargada (vía sslGenerateMatrix/sslUseMatrix).
 * - VIGENERE_ALG: requiere una llamada previa a sslSetParamVigenere().
 *   Los caracteres fuera del alfabeto se copian sin transformar; el resto de
 *   @p sTarget (más allá de la longitud devuelta) se rellena con espacios.
 *
 * @note Con VIGENERE_ALG la longitud devuelta es la longitud útil del texto:
 *       se corta en el primer nulo y sin los espacios ASCII del final. Esos
 *       espacios finales no se cifran. sslDecrypt aplica el mismo criterio,
 *       de modo que el round-trip cifrar->descifrar reproduce el texto útil
 *       (simétrico).
 *
 * @param hCrypto    Handle válido de sslCryptoNew().
 * @param sAlgorithm @c "MATRIX_ALG" o @c "VIGENERE_ALG" (no hace falta
 *                   terminador nulo; la longitud va en @p lenAlgorithm).
 * @param lenAlgorithm Longitud de @p sAlgorithm.
 * @param sSource    Texto a cifrar (máximo 4096 bytes).
 * @param lenSource  Longitud de @p sSource.
 * @param sTarget    Buffer de salida. Si @p lenTarget es mayor que la longitud
 *                   devuelta, el buffer queda terminado con nulo en la posición
 *                   devuelta; si @p lenTarget es exactamente igual a la longitud
 *                   devuelta no se escribe terminador (no hay espacio para él).
 *                   Consume la salida usando la longitud devuelta, no como
 *                   cadena C (con MATRIX_ALG la longitud devuelta siempre
 *                   coincide con @p lenTarget y nunca hay terminador).
 * @param lenTarget  Capacidad de @p sTarget.
 * @return Longitud del texto cifrado escrito en @p sTarget.
 * @retval _LIBSSL_ERRCOD_007 @p sAlgorithm es NULL.
 * @retval _LIBSSL_ERRCOD_008 @p sSource es NULL o @p lenSource < 1.
 * @retval _LIBSSL_ERRCOD_009 @p lenTarget < 1.
 * @retval _LIBSSL_ERRCOD_010 Algoritmo desconocido.
 * @retval _LIBSSL_ERRCOD_011 No hay matriz cargada (MATRIX_ALG).
 * @retval _LIBSSL_ERRCOD_012 No se ha fijado la clave Vigenère.
 * @retval _LIBSSL_ERRCOD_013 @p lenSource > 4096 o el resultado no cabe en
 *                            @p lenTarget.
 * @retval _LIBSSL_ERRCOD_022 @p lenSource o @p lenTarget distintos de la
 *                            longitud de la matriz (MATRIX_ALG).
 *
 * @code
 * unsigned char alg[] = "MATRIX_ALG";
 * const int n = 32;                       // == longitud de la matriz
 * unsigned char texto[n + 1] = "Reunion el lunes a las 9    ";
 * unsigned char cifrado[n + 1] = {0};
 * long r = sslEncrypt(h, alg, 10, texto, n, cifrado, n); // r == n
 * @endcode
 */
CLSCRYPTO_API long sslEncrypt(handleCrypto hCrypto,
                              const unsigned char *sAlgorithm,
                              size_t lenAlgorithm, unsigned char *sSource,
                              size_t lenSource, unsigned char *sTarget,
                              size_t lenTarget);

/**
 * @brief Descifra un texto cifrado con el algoritmo indicado.
 *
 * Requiere el mismo estado que se usó al cifrar: la matriz cargada
 * (MATRIX_ALG) o la clave fijada (VIGENERE_ALG). Con MATRIX_ALG,
 * @p lenSource y @p lenTarget deben ser iguales a la longitud de la matriz.
 *
 * @note Con VIGENERE_ALG la longitud devuelta es la longitud útil del texto
 *       descifrado: sin los espacios ASCII del final (mismo criterio que
 *       sslEncrypt, de modo que el round-trip cifrar->descifrar es simétrico).
 *
 * @param hCrypto    Handle válido de sslCryptoNew().
 * @param sAlgorithm @c "MATRIX_ALG" o @c "VIGENERE_ALG".
 * @param lenAlgorithm Longitud de @p sAlgorithm.
 * @param sSource    Texto cifrado (máximo 4096 bytes).
 * @param lenSource  Longitud de @p sSource.
 * @param sTarget    Buffer de salida. Si @p lenTarget es mayor que la longitud
 *                   devuelta, el buffer queda terminado con nulo en la posición
 *                   devuelta; si @p lenTarget es exactamente igual a la longitud
 *                   devuelta no se escribe terminador (no hay espacio para él).
 *                   Consume la salida usando la longitud devuelta, no como
 *                   cadena C.
 * @param lenTarget  Capacidad de @p sTarget.
 * @return Longitud del texto descifrado escrito en @p sTarget.
 * @retval _LIBSSL_ERRCOD_014 @p sAlgorithm es NULL.
 * @retval _LIBSSL_ERRCOD_015 @p sSource es NULL o @p lenSource < 1.
 * @retval _LIBSSL_ERRCOD_016 @p lenTarget < 1.
 * @retval _LIBSSL_ERRCOD_017 Algoritmo desconocido.
 * @retval _LIBSSL_ERRCOD_018 No se ha fijado la clave Vigenère.
 * @retval _LIBSSL_ERRCOD_019 No hay matriz válida cargada (MATRIX_ALG): nunca
 *                            se cargó una matriz o la última generación falló
 *                            (@p lenSource > 4096). Se informa antes que los
 *                            errores de longitud (@p _LIBSSL_ERRCOD_022).
 * @retval _LIBSSL_ERRCOD_020 @p lenSource > 4096 o el resultado no cabe en
 *                            @p lenTarget.
 * @retval _LIBSSL_ERRCOD_022 @p lenSource o @p lenTarget distintos de la
 *                            longitud de la matriz (MATRIX_ALG).
 */
CLSCRYPTO_API long sslDecrypt(handleCrypto hCrypto,
                              const unsigned char *sAlgorithm,
                              size_t lenAlgorithm, unsigned char *sSource,
                              size_t lenSource, unsigned char *sTarget,
                              size_t lenTarget);

/**
 * @brief Libera el objeto creado con sslCryptoNew() y deja el handle a NULL.
 *
 * Mismo contrato que la variante AIX: recibe el handle por puntero, lo
 * libera y pone el puntero del llamante a NULL, de modo que reutilizarlo
 * tras liberar no produce un uso-after-free. Un handle ya liberado (NULL)
 * se puede volver a pasar sin efecto.
 *
 * @param hCrypto Puntero al handle creado con sslCryptoNew().
 */
CLSCRYPTO_API void sslCryptoFree(handleCrypto *hCrypto);
}

#endif