/**
 * \author Mr.Nobody
 * \file Ccb.c
 * \ingroup Ccb
 * \brief Ccb module common functionality source file.
 *
 * Driver of the coupling and chaining bridge (CCB) of the STM32H5 lines H553, H5F4 and H5F5. The
 * bridge chains the PKA with the SAES and the RNG, so that a private key is generated, wrapped into a
 * blob and used for a protected PKA operation without being visible to the software in clear text.
 *
 * # Division of the work #
 * The module owns the registers of the bridge (CCB_CR, CCB_SR, CCB_REFTAGRx): it selects the
 * coupling and chaining operation (CCOP), writes the reference tag of a blob, watches the status
 * (step, error code, tamper events) and resets the bridge at the end of every sequence (the reset clears
 * the PKA RAM and the SAES). The data of the sequence (PKA RAM writes with the 0xCCB magic number, the
 * SAES key, GCM phases, input and output registers) is moved by the stage executor
 * \ref ccb_ChainStage_t of the configuration, which belongs to the Pka, SAes and Rng side: their
 * public interfaces have no function for the chained transfers, so the module has to be given them.
 * Without the stage executor every sequence is rejected.
 *
 * # Sequence #
 * A request is validated and accepted by \ref Ccb_Set_BlobCreate / \ref Ccb_Set_BlobUse (the
 * CCOP is selected), then \ref Ccb_Task executes one stage per call (prepare, header, payload,
 * final, execute for a usage) and evaluates the status of the bridge after each stage. The sequence
 * ends with the reset of the bridge and the completion callback. The polling is the only mode, the
 * bridge has no interrupt.
 *
 * # Blob layout #
 * IV (\ref CCB_BLOB_IV_BYTES) | encrypted secret (secret size and the zeroed 64-bit word, rounded up to
 * the 16-byte block) | reference tag (\ref CCB_BLOB_TAG_BYTES), size by \ref Ccb_Get_BlobSize.
 *
 * # TrustZone #
 * The sequences need the secure state (the SAES, PKA, RNG and the CCB must have the same security
 * attribute and the bridge is driven with the secure alias). Every function that writes the bridge
 * (the sequences, the abort, the reset and the clear of the bridge at the init) returns
 * \ref CCB_REQUEST_ERROR when the code is not built for the secure state (\c __ARM_FEATURE_CMSE is not 3,
 * the default of the project builds). The initialization (clock, check of the chain), the status and the
 * tamper flags stay available.
 *
 * # Devices without the CCB #
 * The CCB exists on the lines whose CMSIS device header defines \c CCB (STM32H553, H5F4, H5F5). Every
 * public function checks it (\c defined(CCB)): on a device without the peripheral it only returns
 * \ref CCB_REQUEST_ERROR (\ref Ccb_Task does nothing, \ref Ccb_Get_ModuleVersion returns the version).
 *
 */
/* ============================== INCLUDES ================================== */
#include "Ccb.h"                            /* Self include                   */
#include "Ccb_Port.h"                       /* Own port file include          */
#include "Ccb_Types.h"                      /* Module types definitions       */
#include "Ccb_Reg.h"                        /* Register access                */
#include "Pka_Port.h"                       /* PKA state                      */
#include "SAes_Port.h"                      /* SAES state                     */
#include "Rng_Port.h"                       /* RNG state                      */
#include "Rcc_Port.h"                       /* RCC handler functionality      */
#include "Stm32.h"                          /* CCB instance                   */
/* ========================== SYMBOLIC CONSTANTS ============================ */

/** Value of major version of SW module */
#define CCB_MAJOR_VERSION               ( 0u )

/** Value of minor version of SW module */
#define CCB_MINOR_VERSION               ( 1u )

/** Value of patch version of SW module */
#define CCB_PATCH_VERSION               ( 0u )

/* ============================== TYPEDEFS ================================== */

#if defined(CCB)

/** \brief Runtime data of the module */
typedef struct
{
    ccb_FunctionState_t     InitState;        /**< Module is initialized (set by Ccb_Init)             */
    ccb_State_t             State;            /**< Operating state                                     */
    ccb_Result_t            Result;           /**< Outcome of the last sequence                        */
    ccb_CompleteCallback_t  CompleteCallback; /**< Called when a sequence ends                         */
    ccb_ChainStage_t        ChainStage;       /**< Stage executor of the chain                         */
    ccb_Sequence_t          Sequence;         /**< Kind of the running sequence                        */
    ccb_Stage_t             Stage;            /**< Stage executed by the next \ref Ccb_Task            */
    ccb_BlobCreateRequest_t Create;           /**< Accepted blob creation request                      */
    ccb_BlobUseRequest_t    Use;              /**< Accepted blob usage request                         */
}   ccb_RuntimeData_t;

/* ======================== FORWARD DECLARATIONS ============================ */

static ccb_RequestState_t   Ccb_Check_Chain         ( void );
static ccb_RequestState_t   Ccb_Init_Bridge         ( void );
static ccb_RequestState_t   Ccb_Check_Curve         ( ccb_Operation_t operation, const pka_Curve_t * const curve );
static ccb_RequestState_t   Ccb_Check_CreateRequest ( const ccb_BlobCreateRequest_t * const request );
static ccb_RequestState_t   Ccb_Check_UseRequest    ( const ccb_BlobUseRequest_t * const request );
static ccb_RequestState_t   Ccb_Check_Point         ( const pka_EccPoint_t * const point );
static ccb_RequestState_t   Ccb_Check_Ready         ( void );
static ccb_Size_t           Ccb_Calc_SecretSize     ( ccb_Operation_t operation, const pka_Curve_t * const curve );
static ccb_Size_t           Ccb_Calc_BlobSize       ( ccb_Operation_t operation, const pka_Curve_t * const curve );
static ccb_Ccop_t           Ccb_Get_Ccop            ( ccb_Sequence_t sequence,
                                                      ccb_Operation_t operation,
                                                      ccb_KeySource_t source );
static ccb_Result_t         Ccb_Get_StatusResult    ( void );
static ccb_Stage_t          Ccb_Get_NextStage       ( ccb_Sequence_t sequence, ccb_Stage_t stage );
static ccb_RequestState_t   Ccb_Start_Sequence      ( ccb_Sequence_t sequence, ccb_Ccop_t ccop );
static void                 Ccb_Run_Stage           ( void );
static void                 Ccb_Finish_Sequence     ( ccb_Result_t result );
static void                 Ccb_Reset_RuntimeData   ( void );

/* ========================== SYMBOLIC CONSTANTS ============================ */

/** Type of the build: the code is built for the secure state (CMSE) or for the nonsecure state */
#if defined(__ARM_FEATURE_CMSE) && \
    ( 3 == __ARM_FEATURE_CMSE )
#define CCB_SECURE_STATE_BUILD          ( CCB_FUNCTION_ACTIVE )
#else
#define CCB_SECURE_STATE_BUILD          ( CCB_FUNCTION_INACTIVE )
#endif

/** Highest operand size of an ECC operation in bytes (the operand size field of the PKA is in bits) */
#define CCB_ECC_SIZE_MAX                ( PKA_MAX_ECC_OPERAND_BITS / 8u )

/** Highest operand size of a modular exponentiation in bytes */
#define CCB_RSA_SIZE_MAX                ( PKA_MAX_RSA_OPERAND_BITS / 8u )

/** Factor of the secret of the modular exponentiation (the exponent and the phi value) */
#define CCB_MOD_EXP_SECRET_FACTOR       ( 2u )

/** Lowest error code of CCB_SR.OPERR reporting a trivial random IV (all 0s or all 1s) */
#define CCB_OPERR_IV_TRIVIAL_FIRST      ( 0x09u )

/** Highest error code of CCB_SR.OPERR reporting a trivial random IV (all 0s or all 1s) */
#define CCB_OPERR_IV_TRIVIAL_LAST       ( 0x0Bu )

/** Error code of CCB_SR.OPERR reporting that the tag of the SAES differs from the reference tag */
#define CCB_OPERR_TAG_MISMATCH          ( 0x0Cu )

/* =============================== MACROS =================================== */

/* ========================== EXPORTED VARIABLES ============================ */

/* =========================== LOCAL VARIABLES ============================== */

/** \brief Runtime data of the module */
static ccb_RuntimeData_t ccb_RuntimeData =
{
    .InitState        = CCB_FUNCTION_INACTIVE,
    .State            = CCB_STATE_UNINIT,
    .Result           = CCB_RESULT_NONE,
    .CompleteCallback = CCB_NULL_PTR,
    .ChainStage       = CCB_NULL_PTR,
    .Sequence         = CCB_SEQUENCE_CREATE,
    .Stage            = CCB_STAGE_PREPARE,
};

#endif /* CCB */

/* ========================= EXPORTED FUNCTIONS ============================= */

/**
 * \brief Returns module SW version
 *
 * \return Module SW version
 */
ccb_ModuleVersion_t Ccb_Get_ModuleVersion( void )
{
    ccb_ModuleVersion_t retVersion;

    retVersion.Major = CCB_MAJOR_VERSION;
    retVersion.Minor = CCB_MINOR_VERSION;
    retVersion.Patch = CCB_PATCH_VERSION;

    return ( retVersion );
}


/**
 * \brief Initializes the coupling and chaining bridge.
 *
 * Sequence: check of the chain (the PKA, the SAES and the RNG are initialized, the RNG runs),
 * peripheral clock (RCC), reset of the bridge (secure state build only, preliminary step of every
 * protected operation, the status is checked), storing of the configuration. A failure after the
 * first change deinitializes the module (\ref Ccb_Deinit) and returns \ref CCB_REQUEST_ERROR.
 *
 * \pre   The Pka, SAes and Rng modules are initialized by the application (their clocks, the
 *        random number generator without a pending error) and the four peripherals have the same
 *        security and privilege attributes (Gtzc), otherwise \ref CCB_REQUEST_ERROR is returned and
 *        nothing is changed.
 *
 * \param ccbConfig [in]: Pointer to CCB configuration, see \ref ccb_Config_t. Must not be CCB_NULL_PTR.
 *
 * \return Function processing state. Returns \ref CCB_REQUEST_OK if request
 *         was processed without problems. Otherwise returns \ref CCB_REQUEST_ERROR.
 */
ccb_RequestState_t Ccb_Init( const ccb_Config_t * const ccbConfig )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

#if defined(CCB)
    if( ( CCB_NULL_PTR          != ccbConfig                 ) &&
        ( CCB_XFER_MODE_UNUSED  >  ccbConfig->XferMode       ) &&
        ( CCB_FUNCTION_INACTIVE == ccb_RuntimeData.InitState )    )
    {
        retState = Ccb_Check_Chain();

        if( CCB_REQUEST_OK == retState )
        {
            const rcc_RequestState_t rccState = Rcc_Set_PeriphActive( RCC_PERIPH_CCB );

            if( RCC_REQUEST_OK == rccState )
            {
                ccb_RuntimeData.InitState        = CCB_FUNCTION_ACTIVE;
                ccb_RuntimeData.State            = CCB_STATE_IDLE;
                ccb_RuntimeData.Result           = CCB_RESULT_NONE;
                ccb_RuntimeData.CompleteCallback = ccbConfig->CompleteCallback;
                ccb_RuntimeData.ChainStage       = ccbConfig->ChainStage;

                retState = Ccb_Init_Bridge();
            }
            else
            {
                retState = CCB_REQUEST_ERROR;
            }

            if( CCB_REQUEST_OK != retState )
            {
                (void)Ccb_Deinit();
                retState = CCB_REQUEST_ERROR;
            }
            else
            {
                /* Module is initialized */
            }
        }
        else
        {
            /* The chain is not ready, nothing is changed */
            retState = CCB_REQUEST_ERROR;
        }
    }
    else
    {
        retState = CCB_REQUEST_ERROR;
    }
#else
    (void)ccbConfig;
#endif /* CCB */

    return ( retState );
}


/**
 * \brief Deinitializes module Ccb
 *
 * A running sequence is aborted by the reset of the bridge (secure state build only), the
 * peripheral clock is disabled and the runtime data (callbacks) are removed. A module which is
 * not initialized touches no register of the CCB.
 *
 * \return Function processing state. Returns \ref CCB_REQUEST_OK if request
 *         was processed without problems. Otherwise returns \ref CCB_REQUEST_ERROR (the
 *         module is deinitialized anyway).
 */
ccb_RequestState_t Ccb_Deinit( void )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

#if defined(CCB)
    retState = CCB_REQUEST_OK;

    if( CCB_FUNCTION_ACTIVE == ccb_RuntimeData.InitState )
    {
        if( CCB_FUNCTION_ACTIVE == CCB_SECURE_STATE_BUILD )
        {
            const ccb_RequestState_t resetState = Ccb_Reg_Set_Reset();

            if( CCB_REQUEST_OK != resetState )
            {
                retState = CCB_REQUEST_ERROR;
            }
            else
            {
                /* Bridge is reset */
            }
        }
        else
        {
            /* Nonsecure state build does not write the bridge */
        }

        const rcc_RequestState_t rccState = Rcc_Set_PeriphInactive( RCC_PERIPH_CCB );

        if( RCC_REQUEST_OK != rccState )
        {
            retState = CCB_REQUEST_ERROR;
        }
        else
        {
            /* Clock is disabled */
        }
    }
    else
    {
        /* Module is not initialized, registers are not touched */
    }

    Ccb_Reset_RuntimeData();
#endif /* CCB */

    return ( retState );
}


/**
 * \brief Main task of module Ccb
 *
 * Executes one stage of the running sequence through the stage executor of the configuration and
 * evaluates the status of the bridge. After the last stage the bridge is reset and the completion
 * callback is called. Does nothing when no sequence runs.
 */
void Ccb_Task( void )
{
#if defined(CCB)
    if( ( CCB_FUNCTION_ACTIVE == ccb_RuntimeData.InitState ) &&
        ( CCB_STATE_BUSY      == ccb_RuntimeData.State     )    )
    {
        Ccb_Run_Stage();
    }
    else
    {
        /* No sequence is running */
    }
#endif /* CCB */

    return;
}


/**
 * \brief Fills the configuration with the default values: polling, no callback, no stage executor.
 *
 * \param ccbConfig [out]: Pointer to the configuration to fill, must not be CCB_NULL_PTR
 *
 * \return \ref CCB_REQUEST_OK when the configuration was filled, otherwise \ref CCB_REQUEST_ERROR
 */
ccb_RequestState_t Ccb_Get_DefaultConfig( ccb_Config_t * const ccbConfig )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

#if defined(CCB)
    if( CCB_NULL_PTR != ccbConfig )
    {
        ccbConfig->XferMode         = CCB_XFER_MODE_POLL;
        ccbConfig->CompleteCallback = CCB_NULL_PTR;
        ccbConfig->ChainStage       = CCB_NULL_PTR;

        retState = CCB_REQUEST_OK;
    }
    else
    {
        retState = CCB_REQUEST_ERROR;
    }
#else
    (void)ccbConfig;
#endif /* CCB */

    return ( retState );
}


/**
 * \brief Tells whether the bridge supports a protected operation.
 *
 * All three operations are supported by the bridge of the STM32H5.
 *
 * \param operation [in]:  Protected operation
 * \param supported [out]: \ref CCB_FUNCTION_ACTIVE when the operation is supported, must not be CCB_NULL_PTR
 *
 * \return \ref CCB_REQUEST_OK when the answer was given, \ref CCB_REQUEST_ERROR for an invalid parameter
 */
ccb_RequestState_t Ccb_Get_Capability( ccb_Operation_t operation, ccb_FunctionState_t * const supported )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

#if defined(CCB)
    if( ( CCB_NULL_PTR  != supported ) &&
        ( CCB_OP_UNUSED >  operation )    )
    {
        *supported = CCB_FUNCTION_ACTIVE;
        retState   = CCB_REQUEST_OK;
    }
    else
    {
        retState = CCB_REQUEST_ERROR;
    }
#else
    (void)operation;
    (void)supported;
#endif /* CCB */

    return ( retState );
}


/**
 * \brief Calculates the byte count of the blob of an operation.
 *
 * Blob = IV + encrypted secret + reference tag. The secret is the private key (ECC) or the exponent
 * and the phi value (modular exponentiation), followed by the zeroed 64-bit word and rounded up to
 * the AES block.
 *
 * \param operation [in]:  Protected operation
 * \param curve     [in]:  Curve (ECC) or the structure with the operand size in SizeBytes (modular
 *                         exponentiation), see \ref ccb_BlobCreateRequest_t. Must not be CCB_NULL_PTR.
 * \param blobSize  [out]: Byte count of the blob, must not be CCB_NULL_PTR
 *
 * \return \ref CCB_REQUEST_OK when the size was calculated, \ref CCB_REQUEST_ERROR for an invalid parameter
 */
ccb_RequestState_t Ccb_Get_BlobSize( ccb_Operation_t operation,
                                     const pka_Curve_t * const curve,
                                     ccb_Size_t * const blobSize )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

#if defined(CCB)
    if( CCB_NULL_PTR != blobSize )
    {
        retState = Ccb_Check_Curve( operation, curve );

        if( CCB_REQUEST_OK == retState )
        {
            *blobSize = Ccb_Calc_BlobSize( operation, curve );
        }
        else
        {
            /* Invalid operation or curve, nothing is returned */
        }
    }
    else
    {
        retState = CCB_REQUEST_ERROR;
    }
#else
    (void)operation;
    (void)curve;
    (void)blobSize;
#endif /* CCB */

    return ( retState );
}


/**
 * \brief Starts a blob creation (one-time sequence).
 *
 * The request is validated (nothing is written on an error), copied and the operation of the bridge
 * is selected. The sequence is executed by \ref Ccb_Task, the outcome is reported by the completion
 * callback and read by \ref Ccb_Get_Result. The request buffers must stay valid until the end.
 *
 * \pre   The module is initialized and idle, the stage executor is configured, the code is built for
 *        the secure state, the bridge is idle without an error, otherwise \ref CCB_REQUEST_ERROR.
 *
 * \param request [in]: Pointer to the request, see \ref ccb_BlobCreateRequest_t. Must not be CCB_NULL_PTR.
 *
 * \return \ref CCB_REQUEST_OK when the sequence was started, otherwise \ref CCB_REQUEST_ERROR
 */
ccb_RequestState_t Ccb_Set_BlobCreate( const ccb_BlobCreateRequest_t * const request )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

#if defined(CCB)
    retState = Ccb_Check_CreateRequest( request );

    if( CCB_REQUEST_OK == retState )
    {
        retState = Ccb_Check_Ready();
    }
    else
    {
        /* Invalid request, nothing is written */
    }

    if( CCB_REQUEST_OK == retState )
    {
        const ccb_Ccop_t ccop = Ccb_Get_Ccop( CCB_SEQUENCE_CREATE, request->Operation, request->Source );

        ccb_RuntimeData.Create = *request;

        retState = Ccb_Start_Sequence( CCB_SEQUENCE_CREATE, ccop );
    }
    else
    {
        /* Not ready, nothing is written */
    }
#else
    (void)request;
#endif /* CCB */

    return ( retState );
}


/**
 * \brief Starts a blob usage (repeated sequence).
 *
 * The request is validated (nothing is written on an error), copied and the operation of the bridge
 * is selected. The sequence is executed by \ref Ccb_Task, the reference tag of the blob is written
 * to the bridge after the preparation stage. The outcome is reported by the completion callback and
 * read by \ref Ccb_Get_Result. The request buffers must stay valid until the end.
 *
 * \pre   The module is initialized and idle, the stage executor is configured, the code is built for
 *        the secure state, the bridge is idle without an error, otherwise \ref CCB_REQUEST_ERROR.
 *
 * \param request [in]: Pointer to the request, see \ref ccb_BlobUseRequest_t. Must not be CCB_NULL_PTR.
 *
 * \return \ref CCB_REQUEST_OK when the sequence was started, otherwise \ref CCB_REQUEST_ERROR
 */
ccb_RequestState_t Ccb_Set_BlobUse( const ccb_BlobUseRequest_t * const request )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

#if defined(CCB)
    retState = Ccb_Check_UseRequest( request );

    if( CCB_REQUEST_OK == retState )
    {
        retState = Ccb_Check_Ready();
    }
    else
    {
        /* Invalid request, nothing is written */
    }

    if( CCB_REQUEST_OK == retState )
    {
        const ccb_Ccop_t ccop = Ccb_Get_Ccop( CCB_SEQUENCE_USE, request->Operation, CCB_KEY_UNUSED );

        ccb_RuntimeData.Use = *request;

        retState = Ccb_Start_Sequence( CCB_SEQUENCE_USE, ccop );
    }
    else
    {
        /* Not ready, nothing is written */
    }
#else
    (void)request;
#endif /* CCB */

    return ( retState );
}


/**
 * \brief Aborts the running sequence.
 *
 * The bridge is reset, which clears the PKA RAM and the SAES. No callback is called, the result of
 * the aborted sequence is \ref CCB_RESULT_NONE.
 *
 * \return \ref CCB_REQUEST_OK when a sequence was aborted, \ref CCB_REQUEST_ERROR when the module is not
 *         initialized, no sequence runs, the code is not built for the secure state or the reset failed
 */
ccb_RequestState_t Ccb_Set_Abort( void )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

#if defined(CCB)
    if( ( CCB_FUNCTION_ACTIVE == ccb_RuntimeData.InitState ) &&
        ( CCB_STATE_BUSY      == ccb_RuntimeData.State     ) &&
        ( CCB_FUNCTION_ACTIVE == CCB_SECURE_STATE_BUILD    )    )
    {
        retState = Ccb_Reg_Set_Reset();

        ccb_RuntimeData.State  = CCB_STATE_IDLE;
        ccb_RuntimeData.Result = CCB_RESULT_NONE;
        ccb_RuntimeData.Stage  = CCB_STAGE_PREPARE;
    }
    else
    {
        retState = CCB_REQUEST_ERROR;
    }
#endif /* CCB */

    return ( retState );
}


/**
 * \brief Reads the operating state of the module.
 *
 * \param ccbState [out]: Operating state, \ref CCB_STATE_UNINIT before the initialization. Must not be CCB_NULL_PTR.
 *
 * \return \ref CCB_REQUEST_OK when the state was returned, otherwise \ref CCB_REQUEST_ERROR
 */
ccb_RequestState_t Ccb_Get_State( ccb_State_t * const ccbState )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

#if defined(CCB)
    if( CCB_NULL_PTR != ccbState )
    {
        *ccbState = ccb_RuntimeData.State;
        retState  = CCB_REQUEST_OK;
    }
    else
    {
        retState = CCB_REQUEST_ERROR;
    }
#else
    (void)ccbState;
#endif /* CCB */

    return ( retState );
}


/**
 * \brief Reads the outcome of the last sequence.
 *
 * \param result [out]: Outcome, \ref CCB_RESULT_NONE when no sequence finished yet. Must not be CCB_NULL_PTR.
 *
 * \return \ref CCB_REQUEST_OK when the outcome was returned, \ref CCB_REQUEST_ERROR for an invalid
 *         parameter or a module which is not initialized
 */
ccb_RequestState_t Ccb_Get_Result( ccb_Result_t * const result )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

#if defined(CCB)
    if( ( CCB_NULL_PTR        != result                    ) &&
        ( CCB_FUNCTION_ACTIVE == ccb_RuntimeData.InitState )    )
    {
        *result  = ccb_RuntimeData.Result;
        retState = CCB_REQUEST_OK;
    }
    else
    {
        retState = CCB_REQUEST_ERROR;
    }
#else
    (void)result;
#endif /* CCB */

    return ( retState );
}


/**
 * \brief Reads the tamper events of the cryptographic subsystem (CCB_SR.TAMP_EVT0 to TAMP_EVT5).
 *
 * The flags are cleared by the reset of the bridge (\ref Ccb_Set_Reset), the hardware does not clear
 * them otherwise. The read has no side effect.
 *
 * \param tamperFlags [out]: Bit mask of \ref ccb_Tamper_t items, must not be CCB_NULL_PTR
 *
 * \return \ref CCB_REQUEST_OK when the flags were returned, \ref CCB_REQUEST_ERROR for an invalid
 *         parameter or a module which is not initialized
 */
ccb_RequestState_t Ccb_Get_TamperFlags( ccb_TamperMask_t * const tamperFlags )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

#if defined(CCB)
    if( ( CCB_NULL_PTR        != tamperFlags               ) &&
        ( CCB_FUNCTION_ACTIVE == ccb_RuntimeData.InitState )    )
    {
        const ccb_Status_t status = Ccb_Reg_Get_Status();

        *tamperFlags = status.Tamper;
        retState     = CCB_REQUEST_OK;
    }
    else
    {
        retState = CCB_REQUEST_ERROR;
    }
#else
    (void)tamperFlags;
#endif /* CCB */

    return ( retState );
}


/**
 * \brief Resets the bridge after an error or a tamper event (software reset, clears the chaining
 *        state, the error code and the tamper flags, the SAES and the PKA).
 *
 * \pre   The module is initialized, no sequence runs (use \ref Ccb_Set_Abort for a running one) and
 *        the code is built for the secure state.
 *
 * \return \ref CCB_REQUEST_OK when the bridge is idle after the reset, otherwise \ref CCB_REQUEST_ERROR
 */
ccb_RequestState_t Ccb_Set_Reset( void )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

#if defined(CCB)
    if( ( CCB_FUNCTION_ACTIVE == ccb_RuntimeData.InitState ) &&
        ( CCB_STATE_IDLE      == ccb_RuntimeData.State     ) &&
        ( CCB_FUNCTION_ACTIVE == CCB_SECURE_STATE_BUILD    )    )
    {
        retState = Ccb_Reg_Set_Reset();
    }
    else
    {
        retState = CCB_REQUEST_ERROR;
    }
#endif /* CCB */

    return ( retState );
}

/* ========================== LOCAL FUNCTIONS =============================== */

#if defined(CCB)

/**
 * \brief Checks that the PKA, the SAES and the RNG of the chain are initialized.
 *
 * \return \ref CCB_REQUEST_OK when all three are ready, otherwise \ref CCB_REQUEST_ERROR
 */
static ccb_RequestState_t Ccb_Check_Chain( void )
{
    ccb_RequestState_t  retState = CCB_REQUEST_ERROR;
    pka_State_t         pkaState = PKA_STATE_UNINIT;
    sAes_State_t        sAesState = SAES_STATE_UNINIT;
    rng_FunctionState_t rngState = RNG_FUNCTION_INACTIVE;

    const pka_RequestState_t  pkaQuery  = Pka_Get_State( &pkaState );
    const sAes_RequestState_t sAesQuery = SAes_Get_State( &sAesState );
    const rng_RequestState_t  rngQuery  = Rng_Get_ExecState( RNG_PERIPH_1, &rngState );

    if( ( PKA_REQUEST_OK      == pkaQuery  ) &&
        ( PKA_STATE_UNINIT    != pkaState  ) &&
        ( SAES_REQUEST_OK     == sAesQuery ) &&
        ( SAES_STATE_UNINIT   != sAesState ) &&
        ( RNG_REQUEST_OK      == rngQuery  ) &&
        ( RNG_FUNCTION_ACTIVE == rngState  )    )
    {
        retState = CCB_REQUEST_OK;
    }
    else
    {
        retState = CCB_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Brings the bridge to the idle state at the initialization.
 *
 * Secure state build: the bridge is reset (preliminary step of every protected operation) and the status
 * is checked (idle, no error code, no tamper event). The nonsecure state build does not write the
 * bridge and has nothing to check.
 *
 * \return \ref CCB_REQUEST_OK when the bridge is idle (or is not driven), otherwise \ref CCB_REQUEST_ERROR
 */
static ccb_RequestState_t Ccb_Init_Bridge( void )
{
    ccb_RequestState_t retState = CCB_REQUEST_OK;

    if( CCB_FUNCTION_ACTIVE == CCB_SECURE_STATE_BUILD )
    {
        retState = Ccb_Reg_Set_Reset();

        if( CCB_REQUEST_OK == retState )
        {
            const ccb_Status_t status = Ccb_Reg_Get_Status();

            if( ( CCB_FLAG_RESET != status.Busy    ) ||
                ( 0u             != status.OpError ) ||
                ( 0u             != status.Tamper  )    )
            {
                retState = CCB_REQUEST_ERROR;
            }
            else
            {
                /* The bridge is idle without an error */
            }
        }
        else
        {
            /* The bridge did not finish the reset */
        }
    }
    else
    {
        /* Nonsecure state build does not write the bridge */
    }

    return ( retState );
}


/**
 * \brief Checks the curve of an operation.
 *
 * ECC operations need the whole curve and its size up to the PKA limit, the modular exponentiation
 * needs the modulus and the operand size up to the PKA limit.
 *
 * \param operation [in]: Protected operation
 * \param curve     [in]: Curve to check
 *
 * \return \ref CCB_REQUEST_OK for a valid curve, otherwise \ref CCB_REQUEST_ERROR
 */
static ccb_RequestState_t Ccb_Check_Curve( ccb_Operation_t operation, const pka_Curve_t * const curve )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

    if( ( CCB_OP_UNUSED >  operation ) &&
        ( CCB_NULL_PTR  != curve     )    )
    {
        if( CCB_OP_MOD_EXP == operation )
        {
            if( ( CCB_NULL_PTR     != curve->Modulus   ) &&
                ( 0u               <  curve->SizeBytes ) &&
                ( CCB_RSA_SIZE_MAX >= curve->SizeBytes )    )
            {
                retState = CCB_REQUEST_OK;
            }
            else
            {
                retState = CCB_REQUEST_ERROR;
            }
        }
        else
        {
            if( ( CCB_NULL_PTR     != curve->Modulus   ) &&
                ( CCB_NULL_PTR     != curve->A         ) &&
                ( CCB_NULL_PTR     != curve->B         ) &&
                ( CCB_NULL_PTR     != curve->Gx        ) &&
                ( CCB_NULL_PTR     != curve->Gy        ) &&
                ( CCB_NULL_PTR     != curve->Order     ) &&
                ( 0u               <  curve->SizeBytes ) &&
                ( CCB_ECC_SIZE_MAX >= curve->SizeBytes )    )
            {
                retState = CCB_REQUEST_OK;
            }
            else
            {
                retState = CCB_REQUEST_ERROR;
            }
        }
    }
    else
    {
        retState = CCB_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Checks a point (the pointer and both coordinates).
 *
 * \param point [in]: Point to check
 *
 * \return \ref CCB_REQUEST_OK for a valid point, otherwise \ref CCB_REQUEST_ERROR
 */
static ccb_RequestState_t Ccb_Check_Point( const pka_EccPoint_t * const point )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

    if( CCB_NULL_PTR != point )
    {
        if( ( CCB_NULL_PTR != point->X ) &&
            ( CCB_NULL_PTR != point->Y )    )
        {
            retState = CCB_REQUEST_OK;
        }
        else
        {
            retState = CCB_REQUEST_ERROR;
        }
    }
    else
    {
        retState = CCB_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Validates a blob creation request without touching any register.
 *
 * \param request [in]: Request to check
 *
 * \return \ref CCB_REQUEST_OK for a valid request, otherwise \ref CCB_REQUEST_ERROR
 */
static ccb_RequestState_t Ccb_Check_CreateRequest( const ccb_BlobCreateRequest_t * const request )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

    if( CCB_NULL_PTR != request )
    {
        retState = Ccb_Check_Curve( request->Operation, request->Curve );

        if( ( CCB_REQUEST_OK == retState        ) &&
            ( CCB_KEY_UNUSED >  request->Source ) &&
            ( CCB_NULL_PTR   != request->Blob   )    )
        {
            const ccb_Size_t blobSize   = Ccb_Calc_BlobSize( request->Operation, request->Curve );
            const ccb_Size_t secretSize = Ccb_Calc_SecretSize( request->Operation, request->Curve );

            retState = CCB_REQUEST_OK;

            if( blobSize > request->BlobSize )
            {
                retState = CCB_REQUEST_ERROR;
            }
            else
            {
                /* The blob buffer is large enough */
            }

            if( ( CCB_KEY_GENERATE == request->Source    ) &&
                ( CCB_OP_MOD_EXP   == request->Operation )    )
            {
                /* RSA key pairs cannot be generated by the bridge */
                retState = CCB_REQUEST_ERROR;
            }
            else
            {
                /* The key origin is available for the operation */
            }

            if( ( CCB_KEY_IMPORT == request->Source             ) &&
                ( ( CCB_NULL_PTR == request->ImportKey     ) ||
                  ( secretSize   != request->ImportKeySize )    )    )
            {
                retState = CCB_REQUEST_ERROR;
            }
            else
            {
                /* The imported key is given with the expected size, or no key is imported */
            }

            if( CCB_OP_MOD_EXP != request->Operation )
            {
                const ccb_RequestState_t pointState = Ccb_Check_Point( request->PublicKey );

                if( CCB_REQUEST_OK != pointState )
                {
                    retState = CCB_REQUEST_ERROR;
                }
                else
                {
                    /* The public key buffer is valid */
                }
            }
            else
            {
                /* The modular exponentiation has no public key output */
            }
        }
        else
        {
            retState = CCB_REQUEST_ERROR;
        }
    }
    else
    {
        retState = CCB_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Validates a blob usage request without touching any register.
 *
 * \param request [in]: Request to check
 *
 * \return \ref CCB_REQUEST_OK for a valid request, otherwise \ref CCB_REQUEST_ERROR
 */
static ccb_RequestState_t Ccb_Check_UseRequest( const ccb_BlobUseRequest_t * const request )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

    if( CCB_NULL_PTR != request )
    {
        retState = Ccb_Check_Curve( request->Operation, request->Curve );

        if( ( CCB_REQUEST_OK == retState      ) &&
            ( CCB_NULL_PTR   != request->Blob )    )
        {
            const ccb_Size_t blobSize = Ccb_Calc_BlobSize( request->Operation, request->Curve );

            retState = CCB_REQUEST_OK;

            if( blobSize != request->BlobSize )
            {
                retState = CCB_REQUEST_ERROR;
            }
            else
            {
                /* The blob has the size of this operation */
            }

            if( CCB_OP_ECDSA_SIGN == request->Operation )
            {
                if( ( CCB_NULL_PTR              == request->Digest       ) ||
                    ( 0u                        == request->DigestSize   ) ||
                    ( request->Curve->SizeBytes <  request->DigestSize   ) ||
                    ( CCB_NULL_PTR              == request->Signature    ) ||
                    ( CCB_NULL_PTR              == request->Signature->R ) ||
                    ( CCB_NULL_PTR              == request->Signature->S )    )
                {
                    retState = CCB_REQUEST_ERROR;
                }
                else
                {
                    /* The digest and the signature buffer are valid */
                }
            }
            else if( CCB_OP_ECC_SCALAR_MUL == request->Operation )
            {
                const ccb_RequestState_t peerState   = Ccb_Check_Point( request->PeerPoint );
                const ccb_RequestState_t resultState = Ccb_Check_Point( request->ResultPoint );

                if( ( CCB_REQUEST_OK != peerState   ) ||
                    ( CCB_REQUEST_OK != resultState )    )
                {
                    retState = CCB_REQUEST_ERROR;
                }
                else
                {
                    /* The point and the result buffer are valid */
                }
            }
            else
            {
                if( ( CCB_NULL_PTR == request->Message ) ||
                    ( CCB_NULL_PTR == request->Result  )    )
                {
                    retState = CCB_REQUEST_ERROR;
                }
                else
                {
                    /* The message and the result buffer are valid */
                }
            }
        }
        else
        {
            retState = CCB_REQUEST_ERROR;
        }
    }
    else
    {
        retState = CCB_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Checks that a sequence may be started: the module is initialized and idle, the stage
 *        executor is configured, the build is the secure one and the bridge has no error.
 *
 * \return \ref CCB_REQUEST_OK when a sequence may start, otherwise \ref CCB_REQUEST_ERROR
 */
static ccb_RequestState_t Ccb_Check_Ready( void )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

    if( ( CCB_FUNCTION_ACTIVE == ccb_RuntimeData.InitState  ) &&
        ( CCB_STATE_IDLE      == ccb_RuntimeData.State      ) &&
        ( CCB_NULL_PTR        != ccb_RuntimeData.ChainStage ) &&
        ( CCB_FUNCTION_ACTIVE == CCB_SECURE_STATE_BUILD     )    )
    {
        const ccb_Status_t status = Ccb_Reg_Get_Status();

        if( ( CCB_FLAG_RESET == status.Busy    ) &&
            ( 0u             == status.OpError ) &&
            ( 0u             == status.Tamper  )    )
        {
            retState = CCB_REQUEST_OK;
        }
        else
        {
            /* The bridge is busy or reports an error or a tamper event, it has to be reset first */
            retState = CCB_REQUEST_ERROR;
        }
    }
    else
    {
        retState = CCB_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Calculates the byte count of the secret of an operation (without the zeroed word).
 *
 * \param operation [in]: Protected operation
 * \param curve     [in]: Valid curve
 *
 * \return Byte count of the secret
 */
static ccb_Size_t Ccb_Calc_SecretSize( ccb_Operation_t operation, const pka_Curve_t * const curve )
{
    ccb_Size_t secretSize = curve->SizeBytes;

    if( CCB_OP_MOD_EXP == operation )
    {
        secretSize = (ccb_Size_t)( CCB_MOD_EXP_SECRET_FACTOR * curve->SizeBytes );
    }
    else
    {
        /* ECC: the private key has the size of the curve */
    }

    return ( secretSize );
}


/**
 * \brief Calculates the byte count of the blob of an operation.
 *
 * \param operation [in]: Protected operation
 * \param curve     [in]: Valid curve
 *
 * \return Byte count of the blob
 */
static ccb_Size_t Ccb_Calc_BlobSize( ccb_Operation_t operation, const pka_Curve_t * const curve )
{
    const ccb_Size_t secretSize = Ccb_Calc_SecretSize( operation, curve );
    const ccb_Size_t payload    = (ccb_Size_t)( secretSize + CCB_BLOB_ZERO_WORD_BYTES );
    const ccb_Size_t padded     = (ccb_Size_t)( payload + ( CCB_BLOB_BLOCK_BYTES - 1u ) );
    const ccb_Size_t cipherSize = (ccb_Size_t)( padded - ( padded % CCB_BLOB_BLOCK_BYTES ) );

    return ( (ccb_Size_t)( CCB_BLOB_IV_BYTES + cipherSize + CCB_BLOB_TAG_BYTES ) );
}


/**
 * \brief Selects the coupling and chaining operation of a sequence.
 *
 * The key generated inside by the RNG and the key imported from the CPU have a different operation
 * code at the blob creation.
 *
 * \param sequence  [in]: Blob creation or usage
 * \param operation [in]: Protected operation
 * \param source    [in]: Origin of the key (blob creation only)
 *
 * \return Coupling and chaining operation
 */
static ccb_Ccop_t Ccb_Get_Ccop( ccb_Sequence_t sequence, ccb_Operation_t operation, ccb_KeySource_t source )
{
    ccb_Ccop_t ccop = CCB_CCOP_NONE;

    if( CCB_OP_ECDSA_SIGN == operation )
    {
        if( CCB_SEQUENCE_USE == sequence )
        {
            ccop = CCB_CCOP_ECDSA_USE;
        }
        else if( CCB_KEY_GENERATE == source )
        {
            ccop = CCB_CCOP_ECDSA_CREATE_RNG;
        }
        else
        {
            ccop = CCB_CCOP_ECDSA_CREATE_CPU;
        }
    }
    else if( CCB_OP_ECC_SCALAR_MUL == operation )
    {
        if( CCB_SEQUENCE_USE == sequence )
        {
            ccop = CCB_CCOP_ECC_USE;
        }
        else if( CCB_KEY_GENERATE == source )
        {
            ccop = CCB_CCOP_ECC_CREATE_RNG;
        }
        else
        {
            ccop = CCB_CCOP_ECC_CREATE_CPU;
        }
    }
    else
    {
        if( CCB_SEQUENCE_USE == sequence )
        {
            ccop = CCB_CCOP_MOD_EXP_USE;
        }
        else
        {
            ccop = CCB_CCOP_MOD_EXP_CREATE;
        }
    }

    return ( ccop );
}


/**
 * \brief Evaluates the status of the bridge after a stage.
 *
 * A tamper event wins over an error code. The error codes of the random IV (trivial value) are the
 * RNG error, the mismatch of the reference tag is an invalid blob, any other code is an operation error.
 *
 * \return \ref CCB_RESULT_OK when the bridge reports no tamper event and no error, otherwise the result
 */
static ccb_Result_t Ccb_Get_StatusResult( void )
{
    ccb_Result_t       result = CCB_RESULT_OK;
    const ccb_Status_t status = Ccb_Reg_Get_Status();

    if( 0u != status.Tamper )
    {
        result = CCB_RESULT_TAMPER;
    }
    else if( 0u == status.OpError )
    {
        result = CCB_RESULT_OK;
    }
    else if( ( CCB_OPERR_IV_TRIVIAL_FIRST <= status.OpError ) &&
             ( CCB_OPERR_IV_TRIVIAL_LAST  >= status.OpError )    )
    {
        result = CCB_RESULT_RNG_ERROR;
    }
    else if( CCB_OPERR_TAG_MISMATCH == status.OpError )
    {
        result = CCB_RESULT_BLOB_INVALID;
    }
    else
    {
        result = CCB_RESULT_OPERATION_ERROR;
    }

    return ( result );
}


/**
 * \brief Returns the stage which follows the given one.
 *
 * Creation: prepare, header, payload, final. Usage: the same and the execute stage.
 *
 * \param sequence [in]: Blob creation or usage
 * \param stage    [in]: Stage just executed
 *
 * \return Next stage, \ref CCB_STAGE_UNUSED after the last one
 */
static ccb_Stage_t Ccb_Get_NextStage( ccb_Sequence_t sequence, ccb_Stage_t stage )
{
    ccb_Stage_t nextStage = CCB_STAGE_UNUSED;

    if( CCB_STAGE_FINAL > stage )
    {
        nextStage = (ccb_Stage_t)( (uint32_t)stage + 1u );
    }
    else if( ( CCB_STAGE_FINAL  == stage    ) &&
             ( CCB_SEQUENCE_USE == sequence )    )
    {
        nextStage = CCB_STAGE_EXECUTE;
    }
    else
    {
        nextStage = CCB_STAGE_UNUSED;
    }

    return ( nextStage );
}


/**
 * \brief Selects the operation of the bridge and starts a sequence.
 *
 * \param sequence [in]: Blob creation or usage (the request is already stored)
 * \param ccop     [in]: Coupling and chaining operation
 *
 * \return \ref CCB_REQUEST_OK when the sequence runs, otherwise \ref CCB_REQUEST_ERROR
 */
static ccb_RequestState_t Ccb_Start_Sequence( ccb_Sequence_t sequence, ccb_Ccop_t ccop )
{
    const ccb_RequestState_t retState = Ccb_Reg_Set_Operation( ccop );

    if( CCB_REQUEST_OK == retState )
    {
        ccb_RuntimeData.Sequence = sequence;
        ccb_RuntimeData.Stage    = CCB_STAGE_PREPARE;
        ccb_RuntimeData.Result   = CCB_RESULT_NONE;
        ccb_RuntimeData.State    = CCB_STATE_BUSY;
    }
    else
    {
        /* The bridge did not accept the operation, the module stays idle */
    }

    return ( retState );
}


/**
 * \brief Executes the next stage of the running sequence and evaluates the bridge.
 *
 * The reference tag of a blob usage is written to the bridge after the preparation stage (the tag is the
 * last part of the blob). Any failure or the end of the last stage ends the sequence.
 */
static void Ccb_Run_Stage( void )
{
    const ccb_BlobCreateRequest_t *createRequest = CCB_NULL_PTR;
    const ccb_BlobUseRequest_t    *useRequest    = CCB_NULL_PTR;
    ccb_Result_t                   result        = CCB_RESULT_OK;
    const ccb_Stage_t              stage         = ccb_RuntimeData.Stage;
    const ccb_Sequence_t           sequence      = ccb_RuntimeData.Sequence;

    if( CCB_SEQUENCE_CREATE == sequence )
    {
        createRequest = &ccb_RuntimeData.Create;
    }
    else
    {
        useRequest = &ccb_RuntimeData.Use;
    }

    result = ccb_RuntimeData.ChainStage( stage, createRequest, useRequest );

    if( CCB_RESULT_OK == result )
    {
        result = Ccb_Get_StatusResult();
    }
    else
    {
        /* The stage executor reported the failure */
    }

    if( ( CCB_RESULT_OK     == result   ) &&
        ( CCB_STAGE_PREPARE == stage    ) &&
        ( CCB_SEQUENCE_USE  == sequence )    )
    {
        const ccb_Size_t         tagOffset = (ccb_Size_t)( ccb_RuntimeData.Use.BlobSize - CCB_BLOB_TAG_BYTES );
        const ccb_RequestState_t tagState  = Ccb_Reg_Set_RefTag( &ccb_RuntimeData.Use.Blob[ tagOffset ] );

        if( CCB_REQUEST_OK != tagState )
        {
            result = CCB_RESULT_OPERATION_ERROR;
        }
        else
        {
            /* Reference tag is in the bridge */
        }
    }
    else
    {
        /* No reference tag to write in this stage */
    }

    if( CCB_RESULT_OK == result )
    {
        const ccb_Stage_t nextStage = Ccb_Get_NextStage( sequence, stage );

        if( CCB_STAGE_UNUSED == nextStage )
        {
            Ccb_Finish_Sequence( CCB_RESULT_OK );
        }
        else
        {
            ccb_RuntimeData.Stage = nextStage;
        }
    }
    else
    {
        Ccb_Finish_Sequence( result );
    }

    return;
}


/**
 * \brief Ends the running sequence: the bridge is reset (the PKA RAM and the SAES are cleared), the
 *        result is stored and the completion callback is called.
 *
 * A successful sequence whose reset failed ends with \ref CCB_RESULT_OPERATION_ERROR.
 *
 * \param result [in]: Outcome of the sequence
 */
static void Ccb_Finish_Sequence( ccb_Result_t result )
{
    ccb_Result_t                   finalResult = result;
    const ccb_RequestState_t       resetState  = Ccb_Reg_Set_Reset();
    const ccb_CompleteCallback_t   callback    = ccb_RuntimeData.CompleteCallback;

    if( ( CCB_RESULT_OK  == result     ) &&
        ( CCB_REQUEST_OK != resetState )    )
    {
        finalResult = CCB_RESULT_OPERATION_ERROR;
    }
    else
    {
        /* The outcome is not changed by the reset */
    }

    ccb_RuntimeData.State  = CCB_STATE_IDLE;
    ccb_RuntimeData.Stage  = CCB_STAGE_PREPARE;
    ccb_RuntimeData.Result = finalResult;

    if( CCB_NULL_PTR != callback )
    {
        callback( finalResult );
    }
    else
    {
        /* No callback configured */
    }

    return;
}


/**
 * \brief Sets the runtime data to the state before the initialization.
 */
static void Ccb_Reset_RuntimeData( void )
{
    ccb_RuntimeData.InitState        = CCB_FUNCTION_INACTIVE;
    ccb_RuntimeData.State            = CCB_STATE_UNINIT;
    ccb_RuntimeData.Result           = CCB_RESULT_NONE;
    ccb_RuntimeData.CompleteCallback = CCB_NULL_PTR;
    ccb_RuntimeData.ChainStage       = CCB_NULL_PTR;
    ccb_RuntimeData.Sequence         = CCB_SEQUENCE_CREATE;
    ccb_RuntimeData.Stage            = CCB_STAGE_PREPARE;
}

#endif /* CCB */
