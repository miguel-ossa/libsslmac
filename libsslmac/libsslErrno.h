/*--------------------------------------------------------------------*\
 | libsslErrno.h                                                      |
 | =============                                                      |
 |                                                                    |
 | Include con la definicion de errores para las shared libraries.    |
 |                                                                    |
 |                                                                    |
\*--------------------------------------------------------------------*/

#ifndef _LIBSSL_ERRNO_H
#define _LIBSSL_ERRNO_H

#include <stdio.h>
#ifdef _AIX
#include "cobmain.h"
#include "cobscreen.h"
#include "cobsignal.h"
#include <cobtypes.h>
#include <dlfcn.h>
#endif // _AIX

extern long libssl_errcod;
extern char libssl_errstr[1024];

/*-------------------------------------*\
 |                                     |
 | Definicion de la clase clsLibErrSSL |
 |                                     |
\*-------------------------------------*/
class clsLibErrSSL {
public:
  clsLibErrSSL();

  /* use virtual otherwise linker will try to perform static linkage */
  virtual void sslPerror(const char *strCustomMessage);

private:
};

typedef clsLibErrSSL *handleLiberr;

#ifdef __liberrssl_so_
//----------------------------------------------------------------------
// Wrapper COBOL
extern "C" {
handleLiberr sslLiberrNew() { return (new clsLibErrSSL()); }
void sslPerror(handleLiberr *hLiberr, const char *strCustomMessage) {
  return ((*hLiberr)->sslPerror(strCustomMessage));
}
} // of extern "C"
#endif

extern clsLibErrSSL *myclsLibErrSSL;
extern void (*destroy)(clsLibErrSSL *);

/*--------------------------------------------------------------------*\
 | Carga_LibErrSSL                                                    |
 | ===============                                                    |
 |                                                                    |
 | Carga dinamica de la libreria de gestion de errores.               |
 |                                                                    |
 | Parametros de entrada: ninguno                                     |
 |                                                                    |
 | Parametros de salida: ninguno                                      |
 |                                                                    |
\*--------------------------------------------------------------------*/
#ifdef _AIX
void Carga_LibErrSSL() {
  void *handle = dlopen("liberrssl.so", RTLD_LAZY);
  if (handle == NULL) {
    cobprintf((const unsigned char *)"****EXCEPTION 'liberrssl.so' NOT FOUND!");
    exit(-1);
  }
  clsLibErrSSL *(*create)();
  create = (clsLibErrSSL * (*)()) dlsym(handle, "create_object");
  destroy = (void (*)(clsLibErrSSL *))dlsym(handle, "destroy_object");
  myclsLibErrSSL = (clsLibErrSSL *)create();
}
#endif // _AIX

#define LIBSSL_LIBID_COMUN 0
#define LIBSSL_LIBID_ICU 1
#define LIBSSL_LIBID_SSL 2
#define LIBSSL_LIBID_URL 3
#define LIBSSL_LIBID_SSH 4
#define LIBSSL_LIBID_STL 5

#define LIBSSL_OFFRANGE 100000

#define MAKE_LIBSSL_ERRCOD(LIBID, NUMBER)                                      \
  (long)(-1 * ((LIBID * LIBSSL_OFFRANGE) + NUMBER))
#define MAKE_LIBSSL_ERRSTR(SERROR)                                             \
  snprintf(libssl_errstr, 1024, "%s[%d]: %s() %s", __FILE__, (int)__LINE__,    \
           __func__, SERROR)

#ifdef __libssl_so_
extern "C" {
#endif
// sslGetLastErrorCode ...
// sslGetLastErrorString ...
#ifdef __libssl_so_
}
#endif

/*-------------------------------------------------------------*\
 |                                                             |
 | Definicion de constantes de error para "libicussl.so".      |
 |                                                             |
 | Errores codificados de -100001 a -100020                   |
 | (LIBID_ICU = 1; los codes 001..020 son los definidos       |
 | actualmente; el resto del rango -100001..-199999 queda     |
 | reservado para errores futuros de esa libreria).           |
 |                                                             |
\*-------------------------------------------------------------*/

#define _LIBICUSSL_ERRCOD_001                                                  \
  MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_ICU,                                         \
                     1) /* "ERROR: clsTransliterate::Transliterate() Parameter \
                           cannot be null\n" */
#define _LIBICUSSL_ERRCOD_002                                                  \
  MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_ICU,                                         \
                     2) /* "ERROR: clsTransliterate::Transliterate() lenTarget \
                           not informed\n" */
#define _LIBICUSSL_ERRCOD_003                                                  \
  MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_ICU,                                         \
                     3) /* "ERROR: clsTransliterate::Transliterate() Parameter \
                           cannot be null\n" */
#define _LIBICUSSL_ERRCOD_004                                                  \
  MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_ICU,                                         \
                     4) /* "ERROR: clsTransliterate::Transliterate() Parameter \
                           cannot be null\n" */
#define _LIBICUSSL_ERRCOD_005                                                  \
  MAKE_LIBSSL_ERRCOD(                                                          \
      LIBSSL_LIBID_ICU,                                                        \
      5) /* "ERROR: clsTransliterate::Transliterate() Invalid argument\n" */
#define _LIBICUSSL_ERRCOD_006                                                  \
  MAKE_LIBSSL_ERRCOD(                                                          \
      LIBSSL_LIBID_ICU,                                                        \
      6) /* "ERROR: clsTransliterate::transliterate() Size exceeded\n" */
#define _LIBICUSSL_ERRCOD_007                                                  \
  MAKE_LIBSSL_ERRCOD(                                                          \
      LIBSSL_LIBID_ICU,                                                        \
      7) /* "ERROR: clsNormalize::Normalize() rbtUnaccent cannot be null\n" */
#define _LIBICUSSL_ERRCOD_008                                                  \
  MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_ICU,                                         \
                     8) /* "ERROR: clsNormalize::Normalize() Source parameter  \
                           cannot be null\n" */
#define _LIBICUSSL_ERRCOD_009                                                  \
  MAKE_LIBSSL_ERRCOD(                                                          \
      LIBSSL_LIBID_ICU,                                                        \
      9) /* "ERROR: clsNormalize::Normalize() lenTarget not informed\n" */
#define _LIBICUSSL_ERRCOD_010                                                  \
  MAKE_LIBSSL_ERRCOD(                                                          \
      LIBSSL_LIBID_ICU,                                                        \
      10) /* "ERROR: clsNormalize::Normalize() Parameter cannot be null\n" */
#define _LIBICUSSL_ERRCOD_011                                                  \
  MAKE_LIBSSL_ERRCOD(                                                          \
      LIBSSL_LIBID_ICU,                                                        \
      11) /* "ERROR: clsNormalize::Normalize() Parameter cannot be null\n" */
#define _LIBICUSSL_ERRCOD_012                                                  \
  MAKE_LIBSSL_ERRCOD(                                                          \
      LIBSSL_LIBID_ICU,                                                        \
      12) /* "ERROR: clsNormalize::Normalize() Invalid argument\n" */
#define _LIBICUSSL_ERRCOD_013                                                  \
  MAKE_LIBSSL_ERRCOD(                                                          \
      LIBSSL_LIBID_ICU,                                                        \
      13) /* "ERROR: clsNormalize::normalize Size exceeded\n" */
#define _LIBICUSSL_ERRCOD_014                                                  \
  MAKE_LIBSSL_ERRCOD(                                                          \
      LIBSSL_LIBID_ICU,                                                        \
      14) /* "ERROR: clsConvert::Convert() This object cannot be null\n" */
#define _LIBICUSSL_ERRCOD_015                                                  \
  MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_ICU,                                         \
                     15) /* "ERROR: clsConvert::Convert() Parameter            \
                            'sSourceCodepage' cannot be null\n" */
#define _LIBICUSSL_ERRCOD_016                                                  \
  MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_ICU,                                         \
                     16) /* "ERROR: clsConvert::Convert() Parameter 'sSource'  \
                            cannot be null\n" */
#define _LIBICUSSL_ERRCOD_017                                                  \
  MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_ICU,                                         \
                     17) /* "ERROR: clsConvert::Convert() Parameter            \
                            'sTargetCodepage' cannot be null\n" */
#define _LIBICUSSL_ERRCOD_018                                                  \
  MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_ICU,                                         \
                     18) /* "ERROR: clsConvert::Convert() Parameter            \
                            'lenTarget' cannot be zero\n" */
#define _LIBICUSSL_ERRCOD_019                                                  \
  MAKE_LIBSSL_ERRCOD(                                                          \
      LIBSSL_LIBID_ICU,                                                        \
      19) /* "ERROR: clsConvert::Convert() Error in ucnv_convert\n" */
#define _LIBICUSSL_ERRCOD_020                                                  \
  MAKE_LIBSSL_ERRCOD(                                                          \
      LIBSSL_LIBID_ICU,                                                        \
      20) /* "ERROR: clsConvert::GetAvailableIDs() End of available IDs\n" */

#define _LIBICUSSL_ERRSTR_001 MAKE_LIBSSL_ERRSTR("Parameter cannot be null")
#define _LIBICUSSL_ERRSTR_002 MAKE_LIBSSL_ERRSTR("lenTarget not informed")
#define _LIBICUSSL_ERRSTR_003 MAKE_LIBSSL_ERRSTR("Parameter cannot be null")
#define _LIBICUSSL_ERRSTR_004 MAKE_LIBSSL_ERRSTR("Parameter cannot be null")
#define _LIBICUSSL_ERRSTR_005 MAKE_LIBSSL_ERRSTR("Invalid argument")
#define _LIBICUSSL_ERRSTR_006 MAKE_LIBSSL_ERRSTR("Size exceeded")
#define _LIBICUSSL_ERRSTR_007 MAKE_LIBSSL_ERRSTR("rbtUnaccent cannot be null")
#define _LIBICUSSL_ERRSTR_008                                                  \
  MAKE_LIBSSL_ERRSTR("Source parameter cannot be null")
#define _LIBICUSSL_ERRSTR_009 MAKE_LIBSSL_ERRSTR("lenTarget not informed")
#define _LIBICUSSL_ERRSTR_010 MAKE_LIBSSL_ERRSTR("Parameter cannot be null")
#define _LIBICUSSL_ERRSTR_011 MAKE_LIBSSL_ERRSTR("Parameter cannot be null")
#define _LIBICUSSL_ERRSTR_012 MAKE_LIBSSL_ERRSTR("Invalid argument")
#define _LIBICUSSL_ERRSTR_013 MAKE_LIBSSL_ERRSTR("Size exceeded")
#define _LIBICUSSL_ERRSTR_014 MAKE_LIBSSL_ERRSTR("This object cannot be null")
#define _LIBICUSSL_ERRSTR_015                                                  \
  MAKE_LIBSSL_ERRSTR("Parameter 'sSourceCodepage' cannot be null")
#define _LIBICUSSL_ERRSTR_016                                                  \
  MAKE_LIBSSL_ERRSTR("Parameter 'sSource' cannot be null")
#define _LIBICUSSL_ERRSTR_017                                                  \
  MAKE_LIBSSL_ERRSTR("Parameter 'sTargetCodepage' cannot be null")
#define _LIBICUSSL_ERRSTR_018                                                  \
  MAKE_LIBSSL_ERRSTR("Parameter 'lenTarget' cannot be zero")
#define _LIBICUSSL_ERRSTR_019 MAKE_LIBSSL_ERRSTR("Error in ucnv_convert")
#define _LIBICUSSL_ERRSTR_020 MAKE_LIBSSL_ERRSTR("End of available IDs")

/*-------------------------------------------------------------*\
 |                                                             |
 | Definicion de constantes de error para "libsslmac.so".      |
 |                                                             |
 | Errores codificados de -200001 a -200024                   |
 | (LIBID_SSL = 2; los codes 001..024 son los definidos       |
 | actualmente y son los que documenta libsslmac.h; el resto  |
 | del rango -200001..-299999 queda reservado para errores    |
 | futuros de esta libreria).                                 |
 |                                                             |
 | Fuente unica de verdad: el texto de cada error se define    |
 | una sola vez en _LIBSSL_ERRMSG_xxx; el codigo (_ERRCOD) y   |
 | el string (_ERRSTR) derivan de el. El contrato de cada      |
 | funcion esta documentado con Doxygen en libsslmac.h.        |
 |                                                             |
\*-------------------------------------------------------------*/

#define _LIBSSL_ERRMSG_001                                                     \
  "clsCrypto::SetParamVigenere() Alphabet must be between 0 and 254 characters"
#define _LIBSSL_ERRMSG_002                                                     \
  "clsCrypto::SetParamVigenere() Password must have 6 or more characters"
#define _LIBSSL_ERRMSG_003                                                     \
  "clsCrypto::SetParamVigenere() Alphabet contains repeated characters"
#define _LIBSSL_ERRMSG_004                                                     \
  "clsCrypto::SetParamVigenere() Password char not found in alphabet"
#define _LIBSSL_ERRMSG_005                                                     \
  "clsCrypto::GenerateRandomMatrix() len cannot be greater than LIBSSL_MAX_LEN"
#define _LIBSSL_ERRMSG_006                                                     \
  "clsCrypto::UseMatrix() len cannot be greater than 4 * LIBSSL_MAX_LEN"
#define _LIBSSL_ERRMSG_007                                                     \
  "clsCrypto::Encrypt() Algorithm cannot be null"
#define _LIBSSL_ERRMSG_008                                                     \
  "clsCrypto::Encrypt() Source parameter cannot be null or empty"
#define _LIBSSL_ERRMSG_009                                                     \
  "clsCrypto::Encrypt() lenTarget not informed"
#define _LIBSSL_ERRMSG_010                                                     \
  "clsCrypto::Encrypt() Algorithm not implemented"
#define _LIBSSL_ERRMSG_011                                                     \
  "clsCrypto::Encrypt() Matrix not initialized properly"
#define _LIBSSL_ERRMSG_012                                                     \
  "clsCrypto::Encrypt() Vigenere password not informed"
#define _LIBSSL_ERRMSG_013                                                     \
  "clsCrypto::Encrypt() Size exceeded"
#define _LIBSSL_ERRMSG_014                                                     \
  "clsCrypto::Decrypt() Algorithm cannot be null"
#define _LIBSSL_ERRMSG_015                                                     \
  "clsCrypto::Decrypt() Source parameter cannot be null or empty"
#define _LIBSSL_ERRMSG_016                                                     \
  "clsCrypto::Decrypt() lenTarget not informed"
#define _LIBSSL_ERRMSG_017                                                     \
  "clsCrypto::Decrypt() Algorithm not implemented"
#define _LIBSSL_ERRMSG_018                                                     \
  "clsCrypto::Decrypt() Vigenere password not informed"
#define _LIBSSL_ERRMSG_019                                                     \
  "clsCrypto::Decrypt() Matrix not initialized properly"
#define _LIBSSL_ERRMSG_020                                                     \
  "clsCrypto::Decrypt() Size exceeded"
/* 021 reservado: no se usa en la implementacion actual (cifrado AES legado) */
#define _LIBSSL_ERRMSG_021 "clsCrypto() Couldn't initialize AES cipher"
#define _LIBSSL_ERRMSG_022                                                     \
  "Encrypt()/Decrypt() lenSource or lenTarget different than lenMatrix"
#define _LIBSSL_ERRMSG_023                                                     \
  "clsCrypto::UseMatrix() Invalid matrix"
#define _LIBSSL_ERRMSG_024                                                     \
  "clsCrypto::SetParamVigenere() Parameter cannot be null"

#define _LIBSSL_ERRCOD_001 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 1)
#define _LIBSSL_ERRCOD_002 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 2)
#define _LIBSSL_ERRCOD_003 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 3)
#define _LIBSSL_ERRCOD_004 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 4)
#define _LIBSSL_ERRCOD_005 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 5)
#define _LIBSSL_ERRCOD_006 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 6)
#define _LIBSSL_ERRCOD_007 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 7)
#define _LIBSSL_ERRCOD_008 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 8)
#define _LIBSSL_ERRCOD_009 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 9)
#define _LIBSSL_ERRCOD_010 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 10)
#define _LIBSSL_ERRCOD_011 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 11)
#define _LIBSSL_ERRCOD_012 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 12)
#define _LIBSSL_ERRCOD_013 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 13)
#define _LIBSSL_ERRCOD_014 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 14)
#define _LIBSSL_ERRCOD_015 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 15)
#define _LIBSSL_ERRCOD_016 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 16)
#define _LIBSSL_ERRCOD_017 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 17)
#define _LIBSSL_ERRCOD_018 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 18)
#define _LIBSSL_ERRCOD_019 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 19)
#define _LIBSSL_ERRCOD_020 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 20)
#define _LIBSSL_ERRCOD_021 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 21)
#define _LIBSSL_ERRCOD_022 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 22)
#define _LIBSSL_ERRCOD_023 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 23)
#define _LIBSSL_ERRCOD_024 MAKE_LIBSSL_ERRCOD(LIBSSL_LIBID_SSL, 24)

#define _LIBSSL_ERRSTR_001 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_001)
#define _LIBSSL_ERRSTR_002 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_002)
#define _LIBSSL_ERRSTR_003 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_003)
#define _LIBSSL_ERRSTR_004 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_004)
#define _LIBSSL_ERRSTR_005 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_005)
#define _LIBSSL_ERRSTR_006 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_006)
#define _LIBSSL_ERRSTR_007 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_007)
#define _LIBSSL_ERRSTR_008 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_008)
#define _LIBSSL_ERRSTR_009 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_009)
#define _LIBSSL_ERRSTR_010 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_010)
#define _LIBSSL_ERRSTR_011 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_011)
#define _LIBSSL_ERRSTR_012 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_012)
#define _LIBSSL_ERRSTR_013 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_013)
#define _LIBSSL_ERRSTR_014 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_014)
#define _LIBSSL_ERRSTR_015 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_015)
#define _LIBSSL_ERRSTR_016 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_016)
#define _LIBSSL_ERRSTR_017 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_017)
#define _LIBSSL_ERRSTR_018 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_018)
#define _LIBSSL_ERRSTR_019 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_019)
#define _LIBSSL_ERRSTR_020 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_020)
#define _LIBSSL_ERRSTR_021 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_021)
#define _LIBSSL_ERRSTR_022 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_022)
#define _LIBSSL_ERRSTR_023 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_023)
#define _LIBSSL_ERRSTR_024 MAKE_LIBSSL_ERRSTR(_LIBSSL_ERRMSG_024)

#endif // LIBSSL_ERRNO_H
