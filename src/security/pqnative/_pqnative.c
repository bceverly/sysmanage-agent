/*
 * Copyright (c) 2024-2026 Bryan Everly
 * Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
 * See the LICENSE file in the project root for the full terms.
 *
 * ML-KEM-768 and ML-DSA-87 for Pythons whose `cryptography` lacks them
 * (OpenBSD's LibreSSL, ports/pkgsrc builds on OpenSSL 3.0).
 *
 * The algorithms are the PQ Code Package's mlkem-native and mldsa-native
 * (vendor/, MIT OR Apache-2.0 OR ISC; see vendor/VENDORED.txt), built as
 * portable C only: no assembly backends, so one source builds on every
 * architecture.
 *
 * No randomness is generated here.  Both libraries are built without their
 * randomized API, and every caller passes the bytes in (pq_native.py uses
 * os.urandom), so there is no C random number generator to get wrong on
 * any OS.
 */
#define PY_SSIZE_T_CLEAN
#include <Python.h>

#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX sm_mlkem768
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER static
#define MLK_CONFIG_NO_RANDOMIZED_API
#include "vendor/mlkem/mlkem_native.c"
#include "vendor/mlkem/mlkem_native.h"

#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_NAMESPACE_PREFIX sm_mldsa87
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static
#define MLD_CONFIG_EXTERNAL_API_QUALIFIER static
#define MLD_CONFIG_NO_RANDOMIZED_API
/* Only keypair/signature/verify _internal: the wrapper builds the pure,
 * empty-context prefix itself, and the unused pre-hash / external-mu /
 * pk_from_sk entry points stay out (they warned as unused statics). */
#define MLD_CONFIG_CORE_API_ONLY
#include "vendor/mldsa/mldsa_native.c"
#include "vendor/mldsa/mldsa_native.h"

#define KEM_PK 1184
#define KEM_SK 2400
#define KEM_CT 1088
#define KEM_SS 32
#define DSA_PK 2592
#define DSA_SK 4896
#define DSA_SIG 4627
#define DSA_SEED 32
#define DSA_RND 32

/* Clear secrets from the stack; volatile so the compiler keeps the stores. */
static void
wipe(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--)
        *p++ = 0;
}

static int
exact(const Py_buffer *buf, Py_ssize_t want, const char *what)
{
    if (buf->len != want) {
        PyErr_Format(PyExc_ValueError, "%s must be %zd bytes, got %zd", what,
                     want, buf->len);
        return 0;
    }
    return 1;
}

/* mlkem768_keypair(coins: 64 bytes) -> (public_key, secret_key) */
static PyObject *
kem_keypair(PyObject *self, PyObject *args)
{
    Py_buffer coins;
    uint8_t pk[KEM_PK];
    uint8_t sk[KEM_SK];
    PyObject *out = NULL;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*", &coins))
        return NULL;
    if (exact(&coins, 64, "coins")) {
        if (sm_mlkem768_keypair_derand(pk, sk, coins.buf) == 0)
            out = Py_BuildValue("(y#y#)", pk, (Py_ssize_t)KEM_PK, sk,
                                (Py_ssize_t)KEM_SK);
        else
            PyErr_SetString(PyExc_ValueError, "ML-KEM key generation failed");
    }
    PyBuffer_Release(&coins);
    wipe(sk, sizeof sk);
    return out;
}

/* mlkem768_encaps(public_key, coins: 32 bytes) -> (shared_secret, ciphertext) */
static PyObject *
kem_encaps(PyObject *self, PyObject *args)
{
    Py_buffer pk;
    Py_buffer coins;
    uint8_t ct[KEM_CT];
    uint8_t ss[KEM_SS];
    PyObject *out = NULL;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*y*", &pk, &coins))
        return NULL;
    if (exact(&pk, KEM_PK, "public key") && exact(&coins, 32, "coins")) {
        /* Non-zero = the key failed FIPS 203's modulus check. */
        if (sm_mlkem768_enc_derand(ct, ss, pk.buf, coins.buf) == 0)
            out = Py_BuildValue("(y#y#)", ss, (Py_ssize_t)KEM_SS, ct,
                                (Py_ssize_t)KEM_CT);
        else
            PyErr_SetString(PyExc_ValueError, "invalid ML-KEM-768 public key");
    }
    PyBuffer_Release(&pk);
    PyBuffer_Release(&coins);
    wipe(ss, sizeof ss);
    return out;
}

/* mlkem768_decaps(secret_key, ciphertext) -> shared_secret */
static PyObject *
kem_decaps(PyObject *self, PyObject *args)
{
    Py_buffer sk;
    Py_buffer ct;
    uint8_t ss[KEM_SS];
    PyObject *out = NULL;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*y*", &sk, &ct))
        return NULL;
    if (exact(&sk, KEM_SK, "secret key") && exact(&ct, KEM_CT, "ciphertext")) {
        /* A bad ciphertext still yields a (pseudorandom) secret: implicit
         * rejection, as FIPS 203 requires.  Non-zero = a corrupt key. */
        if (sm_mlkem768_dec(ss, ct.buf, sk.buf) == 0)
            out = Py_BuildValue("y#", ss, (Py_ssize_t)KEM_SS);
        else
            PyErr_SetString(PyExc_ValueError, "invalid ML-KEM-768 secret key");
    }
    PyBuffer_Release(&sk);
    PyBuffer_Release(&ct);
    wipe(ss, sizeof ss);
    return out;
}

/* mldsa87_keypair(seed: 32 bytes) -> (public_key, secret_key) */
static PyObject *
dsa_keypair(PyObject *self, PyObject *args)
{
    Py_buffer seed;
    uint8_t pk[DSA_PK];
    uint8_t sk[DSA_SK];
    PyObject *out = NULL;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*", &seed))
        return NULL;
    if (exact(&seed, DSA_SEED, "seed")) {
        if (sm_mldsa87_keypair_internal(pk, sk, seed.buf) == 0)
            out = Py_BuildValue("(y#y#)", pk, (Py_ssize_t)DSA_PK, sk,
                                (Py_ssize_t)DSA_SK);
        else
            PyErr_SetString(PyExc_ValueError, "ML-DSA key generation failed");
    }
    PyBuffer_Release(&seed);
    wipe(sk, sizeof sk);
    return out;
}

/* mldsa87_sign(secret_key, message, rnd: 32 bytes) -> signature
 * Pure ML-DSA with an empty context string, as cryptography signs. */
static PyObject *
dsa_sign(PyObject *self, PyObject *args)
{
    Py_buffer sk;
    Py_buffer msg;
    Py_buffer rnd;
    uint8_t sig[DSA_SIG];
    static const uint8_t pre[2] = {0, 0}; /* pure ML-DSA, context length 0 */
    PyObject *out = NULL;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*y*y*", &sk, &msg, &rnd))
        return NULL;
    if (exact(&sk, DSA_SK, "secret key") && exact(&rnd, DSA_RND, "rnd")) {
        if (sm_mldsa87_signature_internal(sig, msg.buf, (size_t)msg.len, pre,
                                          sizeof pre, rnd.buf, sk.buf, 0) == 0)
            out = Py_BuildValue("y#", sig, (Py_ssize_t)DSA_SIG);
        else
            PyErr_SetString(PyExc_ValueError, "ML-DSA signing failed");
    }
    PyBuffer_Release(&sk);
    PyBuffer_Release(&msg);
    PyBuffer_Release(&rnd);
    return out;
}

/* mldsa87_verify(public_key, message, signature) -> bool */
static PyObject *
dsa_verify(PyObject *self, PyObject *args)
{
    Py_buffer pk;
    Py_buffer msg;
    Py_buffer sig;
    static const uint8_t pre[2] = {0, 0}; /* pure ML-DSA, context length 0 */
    int ok = 0;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*y*y*", &pk, &msg, &sig))
        return NULL;
    if (exact(&pk, DSA_PK, "public key") && sig.len == DSA_SIG)
        ok = sm_mldsa87_verify_internal(sig.buf, msg.buf, (size_t)msg.len, pre,
                                        sizeof pre, pk.buf, 0) == 0;
    PyBuffer_Release(&pk);
    PyBuffer_Release(&msg);
    PyBuffer_Release(&sig);
    if (PyErr_Occurred())
        return NULL;
    return PyBool_FromLong(ok);
}

static PyMethodDef methods[] = {
    {"mlkem768_keypair", kem_keypair, METH_VARARGS, NULL},
    {"mlkem768_encaps", kem_encaps, METH_VARARGS, NULL},
    {"mlkem768_decaps", kem_decaps, METH_VARARGS, NULL},
    {"mldsa87_keypair", dsa_keypair, METH_VARARGS, NULL},
    {"mldsa87_sign", dsa_sign, METH_VARARGS, NULL},
    {"mldsa87_verify", dsa_verify, METH_VARARGS, NULL},
    {NULL, NULL, 0, NULL},
};

static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT, "_pqnative",
    "ML-KEM-768 / ML-DSA-87 (mlkem-native, mldsa-native).", -1, methods,
    NULL, NULL, NULL, NULL,
};

PyMODINIT_FUNC
PyInit__pqnative(void)
{
    return PyModule_Create(&module);
}
