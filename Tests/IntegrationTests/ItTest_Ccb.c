/**
 * \author Mr.Nobody
 * \file ItTest_Ccb.c
 * \ingroup Ccb
 * \brief Integration tests of the Ccb module on target.
 *
 * The Ccb module runs on the MCU together with the real CCB, PKA, SAES, RNG and RCC hardware. The tests need
 * no board wiring and no fixture feature. The firmware is built for the nonsecure state, so the tests prove
 * what the nonsecure code can do: the blob sizes of the NIST curves and the capability are calculated, the
 * initialization needs the chain (the Rng, Pka and SAes modules initialized) and enables the clock of the
 * bridge without writing it, and the functions that need the secure access (sequences) report an error
 * without touching a register.
 *
 * Used resources:
 * - CCB (clock only in the nonsecure build), RNG, PKA, SAES (initialized for the check of the chain), RCC
 *
 * \note The CCB exists on the STM32H553, H5F4 and H5F5 only: on the other lines the test of the missing
 *       peripheral runs and every other test is ignored by `TEST_IGNORE_MESSAGE`. No board of the IT agent
 *       has the CCB, the tests are compiled and linked but not run on hardware.
 * \note The blob creation and the blob usage with the verification of the signature (the sequences of the
 *       hardware) need the secure state build and the stage executor of the chain (the Pka, SAes and Rng side),
 *       which is not available: the test is ignored by `TEST_IGNORE_MESSAGE`.
 */

/* ============================= INCLUDES =================================== */
#include "unity.h"                          /* Unity testing framework        */
#include "IntegrationTesting.h"             /* Integration testing on target  */
#include "Ccb_Port.h"                       /* Module under test              */
#include "Pka_Port.h"                       /* NIST curves, PKA of the chain  */
#include "SAes_Port.h"                      /* SAES of the chain              */
#include "Rng_Port.h"                       /* RNG of the chain               */
#include "Stm32.h"                          /* CCB instance                   */
/* ============================= TYPEDEFS =================================== */

/** The firmware is built for the secure state */
#if defined(__ARM_FEATURE_CMSE) && \
    ( 3 == __ARM_FEATURE_CMSE )
#define IT_CCB_SECURE_BUILD
#endif

/* ======================= FORWARD DECLARATIONS ============================= */

#if defined(CCB) && \
    !defined(IT_CCB_SECURE_BUILD)
static void ItCcb_Init_Chain( void );
#endif

/* ========================= SYMBOLIC CONSTANTS ============================= */

/** Blob sizes of the NIST curves: IV 12 + encrypted (secret + zeroed word, rounded up to 16) + tag 16 */
#define IT_CCB_BLOB_SIZE_P256               ( 76u )
#define IT_CCB_BLOB_SIZE_P384               ( 92u )

/* ============================= TEST SETUP ================================= */

void setUp( void )
{
    /* No per-test state */
}


void tearDown( void )
{
    /* Peripheral state is cleared by system reset after the test case */
}

/* ============================== TEST CASES ================================ */

/**
 * \brief   Ccb_Get_ModuleVersion() returns the version of the module.
 *
 * \par Expected results
 * - Version is 0.1.0.
 */
void It_Ccb_Get_ModuleVersion_ReturnsVersion( void )
{
    ccb_ModuleVersion_t version = Ccb_Get_ModuleVersion();

    TEST_ASSERT_EQUAL_UINT8( 0u, version.Major );
    TEST_ASSERT_EQUAL_UINT8( 1u, version.Minor );
    TEST_ASSERT_EQUAL_UINT8( 0u, version.Patch );
}


/**
 * \brief   Every function returns the module error on a line without the CCB.
 *
 * \par Expected results
 * - Every function returns \ref CCB_REQUEST_ERROR (the test is ignored on the lines with the CCB).
 */
void It_Ccb_AllFunctions_NoPeripheral_ReturnError( void )
{
#if defined(CCB)
    TEST_IGNORE_MESSAGE( "MCU with the CCB: the peripheral tests run" );
#else
    ccb_Config_t        config      = { CCB_XFER_MODE_POLL, CCB_NULL_PTR, CCB_NULL_PTR };
    ccb_FunctionState_t supported   = CCB_FUNCTION_INACTIVE;
    ccb_Size_t          blobSize    = 0u;
    ccb_State_t         state       = CCB_STATE_IDLE;
    ccb_Result_t        result      = CCB_RESULT_OK;
    ccb_TamperMask_t    tamperFlags = CCB_TAMPER_NONE;

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Init( &config ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Deinit() );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_DefaultConfig( &config ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_Capability( CCB_OP_ECDSA_SIGN, &supported ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_BlobSize( CCB_OP_ECDSA_SIGN, &PKA_CURVE_NIST_P256, &blobSize ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( CCB_NULL_PTR ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( CCB_NULL_PTR ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_Abort() );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_Result( &result ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_TamperFlags( &tamperFlags ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_Reset() );

    Ccb_Task();
#endif /* CCB */
}


/**
 * \brief   Ccb_Get_BlobSize() calculates the blob size of the NIST curves.
 *
 * \par Expected results
 * - P-256: 76 bytes for the ECDSA signature and the ECC scalar multiplication, P-384: 92 bytes.
 */
void It_Ccb_Get_BlobSize_NistCurves_ReturnsSize( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "MCU without the CCB" );
#else
    ccb_Size_t blobSize = 0u;

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_BlobSize( CCB_OP_ECDSA_SIGN, &PKA_CURVE_NIST_P256, &blobSize ) );
    TEST_ASSERT_EQUAL_UINT16( IT_CCB_BLOB_SIZE_P256, blobSize );

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_BlobSize( CCB_OP_ECC_SCALAR_MUL, &PKA_CURVE_NIST_P256, &blobSize ) );
    TEST_ASSERT_EQUAL_UINT16( IT_CCB_BLOB_SIZE_P256, blobSize );

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_BlobSize( CCB_OP_ECDSA_SIGN, &PKA_CURVE_NIST_P384, &blobSize ) );
    TEST_ASSERT_EQUAL_UINT16( IT_CCB_BLOB_SIZE_P384, blobSize );
#endif /* CCB */
}


/**
 * \brief   Ccb_Get_Capability() reports the protected operations as supported.
 *
 * \par Expected results
 * - ECDSA signature, ECC scalar multiplication and modular exponentiation are supported.
 */
void It_Ccb_Get_Capability_Operations_Supported( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "MCU without the CCB" );
#else
    ccb_FunctionState_t supported = CCB_FUNCTION_INACTIVE;

    for( uint32_t operation = 0u; (uint32_t)CCB_OP_UNUSED > operation; operation++ )
    {
        supported = CCB_FUNCTION_INACTIVE;

        TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_Capability( (ccb_Operation_t)operation, &supported ) );
        TEST_ASSERT_EQUAL( CCB_FUNCTION_ACTIVE, supported );
    }
#endif /* CCB */
}


/**
 * \brief   Ccb_Init() needs the chain: the Pka, SAes and Rng modules are not initialized.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_ERROR and the module is not initialized.
 */
void It_Ccb_Init_ChainNotInitialized_ReturnsError( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "MCU without the CCB" );
#else
    ccb_Config_t config;
    ccb_State_t  state = CCB_STATE_IDLE;

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_DefaultConfig( &config ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Init( &config ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_UNINIT, state );
#endif /* CCB */
}


/**
 * \brief   Ccb_Init() in the nonsecure build initializes the module and the sequences are refused.
 *
 * \details The chain is initialized (Rng, Pka, SAes), the bridge is not written by the nonsecure code.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_OK, the state is idle, the result none.
 * - The sequences and the abort return \ref CCB_REQUEST_ERROR, \ref Ccb_Deinit returns \ref CCB_REQUEST_OK.
 * - The test is ignored when the firmware is built for the secure state.
 */
void It_Ccb_Init_Nonsecure_ChainReady_SequencesRefused( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "MCU without the CCB" );
#elif defined(IT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "The firmware is built for the secure state." );
#else
    ccb_Config_t config;
    ccb_State_t  state  = CCB_STATE_UNINIT;
    ccb_Result_t result = CCB_RESULT_OK;

    ItCcb_Init_Chain();

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_DefaultConfig( &config ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Init( &config ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_IDLE, state );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_Result( &result ) );
    TEST_ASSERT_EQUAL( CCB_RESULT_NONE, result );

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( CCB_NULL_PTR ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( CCB_NULL_PTR ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_Abort() );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_Reset() );

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Deinit() );
#endif
}


/**
 * \brief   Blob creation, blob usage and the verification of the signature by the Pka module.
 *
 * \details The sequences of the hardware need the secure state build and the stage executor of the chain
 *          (the Pka, SAes and Rng side), which is not available.
 *
 * \par Expected results
 * - The test is ignored.
 */
void It_Ccb_BlobCreateUse_SignatureVerifies( void )
{
    TEST_IGNORE_MESSAGE( "Needs the secure state build and the stage executor of the Pka / SAes side." );
}

/* ========================== LOCAL FUNCTIONS =============================== */

#if defined(CCB) && \
    !defined(IT_CCB_SECURE_BUILD)

/**
 * \brief Initializes the chain: the Rng, Pka and SAes modules with the default configuration.
 */
static void ItCcb_Init_Chain( void )
{
    rng_ConfigStruct_t rngConfig;
    pka_Config_t       pkaConfig;
    sAes_Config_t      sAesConfig;

    TEST_ASSERT_EQUAL( RNG_REQUEST_OK, Rng_Get_DefaultConfig( &rngConfig ) );
    TEST_ASSERT_EQUAL( RNG_REQUEST_OK, Rng_Init( &rngConfig ) );
    TEST_ASSERT_EQUAL( RNG_REQUEST_OK, Rng_Set_ExecActive( RNG_PERIPH_1 ) );

    TEST_ASSERT_EQUAL( PKA_REQUEST_OK, Pka_Get_DefaultConfig( &pkaConfig ) );
    TEST_ASSERT_EQUAL( PKA_REQUEST_OK, Pka_Init( &pkaConfig ) );

    TEST_ASSERT_EQUAL( SAES_REQUEST_OK, SAes_Get_DefaultConfig( &sAesConfig ) );
    TEST_ASSERT_EQUAL( SAES_REQUEST_OK, SAes_Init( &sAesConfig ) );
}

#endif
