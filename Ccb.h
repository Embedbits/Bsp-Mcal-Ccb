/**
 * \author Mr.Nobody
 * \file Ccb.h
 * \ingroup Ccb
 * \brief Ccb module common functionality header file.
 *
 * This file contains the common functionality used internally by the module,
 * and shall provide interface between the module and the application.
 *
 */

#ifndef CCB_CCB_H
#define CCB_CCB_H

#ifdef __cplusplus
extern "C" {
#endif

/* ============================= INCLUDES =================================== */
#include "Ccb_Types.h"             /* Module types definitions       */
/* ============================= TYPEDEFS =================================== */

/** \brief Kind of a sequence */
typedef enum
{
    CCB_SEQUENCE_CREATE = 0u, /**< Blob creation (one-time sequence)   */
    CCB_SEQUENCE_USE          /**< Blob usage (repeated sequence)      */
}   ccb_Sequence_t;


/** \brief Coupling and chaining operation, the values of CCB_CR.CCOP (RM0517, section 42.7.1) */
typedef enum
{
    CCB_CCOP_NONE             = 0x00u, /**< No operation (the bridge is not active)                           */
    CCB_CCOP_MOD_EXP_CREATE   = 0x44u, /**< Modular exponentiation blob creation, exponent from the CPU       */
    CCB_CCOP_MOD_EXP_USE      = 0x45u, /**< Modular exponentiation blob use                                   */
    CCB_CCOP_ECC_CREATE_CPU   = 0x80u, /**< ECC scalar multiplication blob creation, private key from the CPU */
    CCB_CCOP_ECC_USE          = 0x81u, /**< ECC scalar multiplication blob use                                */
    CCB_CCOP_ECC_CREATE_RNG   = 0x82u, /**< ECC scalar multiplication blob creation, private key from the RNG */
    CCB_CCOP_ECDSA_CREATE_CPU = 0xC0u, /**< ECDSA signature blob creation, private key from the CPU           */
    CCB_CCOP_ECDSA_CREATE_RNG = 0xC2u, /**< ECDSA signature blob creation, private key from the RNG           */
    CCB_CCOP_ECDSA_USE        = 0xC3u  /**< ECDSA signature blob use for ECDSA signature                      */
}   ccb_Ccop_t;

/* ========================= SYMBOLIC CONSTANTS ============================= */

/* ========================= EXPORTED MACROS ================================ */

/* ========================= EXPORTED VARIABLES ============================= */

/* ======================== EXPORTED FUNCTIONS ============================== */

#ifdef __cplusplus
}
#endif

#endif /* CCB_CCB_H */
