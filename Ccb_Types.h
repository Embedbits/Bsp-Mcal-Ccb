/**
 * \defgroup Ccb Ccb
 * \brief Ccb module
 *
 * \author Mr.Nobody
 * \file Ccb_Types.h
 * \ingroup Ccb
 * \brief Ccb module global types definition
 *
 * This file contains the types definitions used across the module and are
 * available for other modules through the Port file. The interface is
 * identical for all families (RM0481 / RM0517, CCB chapter).
 *
 */

#ifndef CCB_CCB_TYPES_H
#define CCB_CCB_TYPES_H
/* ============================== INCLUDES ================================== */
#include "stdint.h"                         /* Standard integer types         */
#include "Pka_Types.h"                      /* Curve, point and signature     */
/* ========================== SYMBOLIC CONSTANTS ============================ */

/** Null pointer definition */
#define CCB_NULL_PTR                        ( ( void* ) 0u )

/** Byte count of the initialization vector of a blob (SAES_IVR1 to SAES_IVR3) */
#define CCB_BLOB_IV_BYTES                   ( 12u )

/** Byte count of the reference tag of a blob (CCB_REFTAGR0 to CCB_REFTAGR3, 128 bit) */
#define CCB_BLOB_TAG_BYTES                  ( 16u )

/** Byte count of one AES block, the encrypted secret is a multiple of it */
#define CCB_BLOB_BLOCK_BYTES                ( 16u )

/** Byte count of the mandatory zeroed 64-bit word after the secret in the PKA RAM */
#define CCB_BLOB_ZERO_WORD_BYTES            ( 8u )

/* ========================== EXPORTED MACROS =============================== */

/* ============================== TYPEDEFS ================================== */

/** \brief Type signaling major version of SW module */
typedef uint8_t ccb_MajorVersion_t;

/** \brief Type signaling minor version of SW module */
typedef uint8_t ccb_MinorVersion_t;

/** \brief Type signaling patch version of SW module */
typedef uint8_t ccb_PatchVersion_t;

/** \brief Type signaling actual version of SW module */
typedef struct
{
    ccb_MajorVersion_t Major; /**< Major version */
    ccb_MinorVersion_t Minor; /**< Minor version */
    ccb_PatchVersion_t Patch; /**< Patch version */
}   ccb_ModuleVersion_t;


/** \brief Function status enumeration */
typedef enum
{
    CCB_FUNCTION_INACTIVE = 0u, /**< Function status is inactive */
    CCB_FUNCTION_ACTIVE         /**< Function status is active   */
}   ccb_FunctionState_t;


/** \brief Flag status enumeration */
typedef enum
{
    CCB_FLAG_RESET = 0u, /**< Flag is not set */
    CCB_FLAG_SET         /**< Flag is set     */
}   ccb_FlagState_t;


/** \brief Enumeration used to signal request processing state */
typedef enum
{
    CCB_REQUEST_ERROR = 0u, /**< Processing request failed  */
    CCB_REQUEST_OK          /**< Processing request succeed */
}   ccb_RequestState_t;


/** \brief One byte of a blob, a key or a message; the length is always passed next to the pointer */
typedef uint8_t ccb_Data_t;

/** \brief Byte count of a blob, a key or a message */
typedef uint16_t ccb_Size_t;


/** \brief Data transfer mode of the module */
typedef enum
{
    CCB_XFER_MODE_POLL = 0u, /**< Sequence is advanced by \ref Ccb_Task (no interrupt of the CCB exists) */
    CCB_XFER_MODE_UNUSED,    /**< Not a valid transfer mode                                              */
    CCB_XFER_MODE_CNT        /**< Count of available transfer modes                                      */
}   ccb_XferMode_t;


/** \brief Module operating state */
typedef enum
{
    CCB_STATE_UNINIT = 0u, /**< \ref Ccb_Init was not called (or failed)   */
    CCB_STATE_IDLE,        /**< Module is initialized, no sequence running */
    CCB_STATE_BUSY         /**< A blob creation or a blob usage is running */
}   ccb_State_t;


/** \brief Protected PKA operation of the bridge */
typedef enum
{
    CCB_OP_ECDSA_SIGN = 0u, /**< ECDSA signature with a protected private key           */
    CCB_OP_ECC_SCALAR_MUL,  /**< ECC scalar multiplication (ECDH) with a protected key  */
    CCB_OP_MOD_EXP,         /**< Modular exponentiation (RSA) with a protected exponent */
    CCB_OP_UNUSED,          /**< Not a valid operation                                  */
    CCB_OP_CNT              /**< Count of available operations                          */
}   ccb_Operation_t;


/** \brief Origin of the private key of a blob creation */
typedef enum
{
    CCB_KEY_GENERATE = 0u, /**< Key generated inside by the RNG chain (not available for \ref CCB_OP_MOD_EXP) */
    CCB_KEY_IMPORT,        /**< Key given by the software in clear text                                       */
    CCB_KEY_UNUSED,        /**< Not a valid key origin                                                        */
    CCB_KEY_CNT            /**< Count of available key origins                                                */
}   ccb_KeySource_t;


/** \brief Outcome of a finished sequence */
typedef enum
{
    CCB_RESULT_NONE = 0u,        /**< No sequence finished yet                                         */
    CCB_RESULT_OK,               /**< Sequence finished without error                                  */
    CCB_RESULT_BLOB_INVALID,     /**< Reference tag of the blob did not match (corrupted, other device) */
    CCB_RESULT_RNG_ERROR,        /**< Random number generator failed (health test, trivial value)      */
    CCB_RESULT_OPERATION_ERROR,  /**< Bridge or a peripheral of the chain reported an error            */
    CCB_RESULT_TAMPER            /**< Tamper event of the cryptographic subsystem                      */
}   ccb_Result_t;


/** \brief Stage of a sequence, executed on the peripherals of the chain through \ref ccb_ChainStage_t */
typedef enum
{
    CCB_STAGE_PREPARE = 0u, /**< PKA enable, SAES key and GCM init with the IV of the blob */
    CCB_STAGE_HEADER,       /**< GCM header phase: the parameters written to the PKA RAM   */
    CCB_STAGE_PAYLOAD,      /**< GCM payload phase: the secret written or loaded           */
    CCB_STAGE_FINAL,        /**< GCM final phase: the tag read or compared by the bridge   */
    CCB_STAGE_EXECUTE,      /**< Blob usage only: PKA started, the result read             */
    CCB_STAGE_UNUSED,       /**< Not a valid stage                                         */
    CCB_STAGE_CNT           /**< Count of available stages                                 */
}   ccb_Stage_t;


/** \brief Tamper events of the cryptographic subsystem (bit mask, CCB_SR.TAMP_EVT0 to TAMP_EVT5) */
typedef enum
{
    CCB_TAMPER_NONE   = 0x00u, /**< No tamper event                              */
    CCB_TAMPER_RNG_0  = 0x01u, /**< Tamper event 0 of the RNG                    */
    CCB_TAMPER_RNG_1  = 0x02u, /**< Tamper event 1 of the RNG                    */
    CCB_TAMPER_SAES_0 = 0x04u, /**< Tamper event 2 of the SAES (registers + RAM) */
    CCB_TAMPER_SAES_1 = 0x08u, /**< Tamper event 3 of the SAES (PKA operations)  */
    CCB_TAMPER_PKA_0  = 0x10u, /**< Tamper event 4 of the PKA                    */
    CCB_TAMPER_PKA_1  = 0x20u, /**< Tamper event 5 of the PKA                    */
    CCB_TAMPER_ALL    = 0x3Fu  /**< All tamper events                            */
}   ccb_Tamper_t;

/** \brief Type used to store a bit mask of \ref ccb_Tamper_t items */
typedef uint32_t ccb_TamperMask_t;


/** \brief Request of a blob creation (one-time sequence) */
typedef struct
{
    ccb_Operation_t    Operation;     /**< Protected operation the blob is made for                                  */
    const pka_Curve_t *Curve;         /**< Curve; for \ref CCB_OP_MOD_EXP only SizeBytes (operand size) used         */
    ccb_KeySource_t    Source;        /**< Generate the key inside or import the given one                           */
    const ccb_Data_t  *ImportKey;     /**< Imported secret, big-endian (ECC key, or exponent + phi), or CCB_NULL_PTR */
    ccb_Size_t         ImportKeySize; /**< Byte count of ImportKey (0 for \ref CCB_KEY_GENERATE)                     */
    ccb_Data_t        *Blob;          /**< Output: IV, encrypted secret, tag (\ref Ccb_Get_BlobSize)                 */
    ccb_Size_t         BlobSize;      /**< Byte count of the Blob buffer                                             */
    pka_EccPoint_t    *PublicKey;     /**< Output: public key (ECC), CCB_NULL_PTR for \ref CCB_OP_MOD_EXP            */
}   ccb_BlobCreateRequest_t;


/** \brief Request of a blob usage (repeated sequence) */
typedef struct
{
    ccb_Operation_t        Operation;   /**< Protected operation, the same as at the creation                         */
    const pka_Curve_t     *Curve;       /**< Curve (or the operand size), the same as at the creation                 */
    const ccb_Data_t      *Blob;        /**< Blob made by a creation on this device                                   */
    ccb_Size_t             BlobSize;    /**< Byte count of the blob                                                   */
    const ccb_Data_t      *Digest;      /**< ECDSA: digest of the message, big-endian                                 */
    ccb_Size_t             DigestSize;  /**< ECDSA: byte count of the digest (1 to the curve size)                    */
    const pka_EccPoint_t  *PeerPoint;   /**< ECC scalar multiplication: the point P                                   */
    const ccb_Data_t      *Message;     /**< MOD_EXP: the input, big-endian, operand size long                        */
    pka_EcdsaSignature_t  *Signature;   /**< Output of ECDSA: signature (r, s)                                        */
    pka_EccPoint_t        *ResultPoint; /**< Output of ECC scalar multiplication: the point k x P                     */
    ccb_Data_t            *Result;      /**< Output of MOD_EXP: the result, big-endian, operand size long             */
}   ccb_BlobUseRequest_t;


/** \brief Completion callback, called by \ref Ccb_Task when a sequence ends */
typedef void (*ccb_CompleteCallback_t)( ccb_Result_t result );

/**
 * \brief Executes one stage of a sequence on the PKA, SAES and RNG of the chain.
 *
 * Exactly one of the request pointers is not CCB_NULL_PTR (creation or usage). The function returns
 * \ref CCB_RESULT_OK to continue, any other result aborts the sequence with that result.
 */
typedef ccb_Result_t (*ccb_ChainStage_t)( ccb_Stage_t stage,
                                          const ccb_BlobCreateRequest_t * const createRequest,
                                          const ccb_BlobUseRequest_t * const useRequest );


/** \brief Module configuration passed to \ref Ccb_Init */
typedef struct
{
    ccb_XferMode_t         XferMode;         /**< Transfer mode (polling)                                          */
    ccb_CompleteCallback_t CompleteCallback; /**< Called when a sequence ends, may be CCB_NULL_PTR                 */
    ccb_ChainStage_t       ChainStage;       /**< Stage executor of the chain, CCB_NULL_PTR rejects every sequence */
}   ccb_Config_t;

#endif /* CCB_CCB_TYPES_H */
