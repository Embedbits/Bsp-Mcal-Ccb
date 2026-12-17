/**
 * \author Mr.Nobody
 * \file Test_Ccb.c
 * \ingroup Ccb
 * \brief Unit tests of Coupling and Chaining Bridge (CCB) module.
 *
 * Ccb.c and Ccb_Reg.c are compiled unchanged, CCB registers are emulated by RegMem, RCC, PKA,
 * SAES and RNG modules are mocked by CMock (the state of the chain, the clock). The stage executor
 * of the chain (\ref ccb_ChainStage_t) is a stub of the test which records the stages.
 * The same source is built twice: the test set "Ccb" is the nonsecure state build (the project
 * builds), the test set "CcbSecure" is the secure state build (__ARM_FEATURE_CMSE is defined as 3
 * for the module and the tests). A test case which needs the secure state is ignored by
 * TEST_IGNORE_MESSAGE in the nonsecure set and the test case of the nonsecure path is ignored in the
 * secure set, because the generated test runner is not preprocessor aware. The CCB exists on the
 * lines H553, H5F4 and H5F5: on the other lines the test cases of the peripheral are ignored and the
 * test case of the missing peripheral runs (every function returns the module error).
 *
 * \note Limitations of the register emulation (RegMem registers are plain memory):
 *       - The bridge does not run: the status register (OPSTEP, OPERR, BUSY, tamper flags) is preset
 *         by the tests, OPSTEP does not follow the stages, the bridge does not raise IPRST by itself.
 *       - A write of CCB_CR is not ignored when the bridge is busy, the module checks BUSY before
 *         it writes. A value which the hardware would not accept (read-back mismatch) is created by
 *         the HW model of RegMem (UtCcb_HwModel_xxx), which runs after every store.
 *       - The reference tag registers keep what is written, the order of the writes is checked
 *         through the value read by the stage stub.
 *       - Every test case is executed in its own process (CTest), the runtime data of the
 *         module start from the reset state in every test.
 */

/* ============================= INCLUDES =================================== */
#include "unity.h"                          /* Unity testing framework        */
#include "RegMem.h"                         /* Register memory emulation      */
#include "Ccb_Port.h"                       /* Module under test              */
#include "MockRcc_Port.h"                   /* RCC module mock                */
#include "MockPka_Port.h"                   /* PKA module mock                */
#include "MockSAes_Port.h"                  /* SAES module mock               */
#include "MockRng_Port.h"                   /* RNG module mock                */
#include "Stm32.h"                          /* CCB registers definition       */
/* ============================= TYPEDEFS =================================== */

/** The test is built for the secure state on a line with the CCB */
#if defined(CCB) && \
    defined(__ARM_FEATURE_CMSE) && \
    ( 3 == __ARM_FEATURE_CMSE )
#define UT_CCB_SECURE_BUILD
#endif

/* ======================= FORWARD DECLARATIONS ============================= */

#if defined(CCB)
static ccb_Config_t         UtCcb_Get_Config                ( void );
static void                 UtCcb_Expect_Chain              ( pka_State_t pkaState,
                                                              sAes_State_t sAesState,
                                                              rng_FunctionState_t rngState );
static void                 UtCcb_Expect_Init               ( void );
static void                 UtCcb_Init_Default              ( void );
static pka_Curve_t          UtCcb_Get_Curve                 ( pka_DataCnt_t sizeBytes );
static ccb_Result_t         UtCcb_ChainStage                ( ccb_Stage_t stage,
                                                              const ccb_BlobCreateRequest_t * const createRequest,
                                                              const ccb_BlobUseRequest_t * const useRequest );
static void                 UtCcb_CompleteCallback          ( ccb_Result_t result );
static ccb_BlobCreateRequest_t UtCcb_Get_CreateRequest      ( void );
static ccb_BlobUseRequest_t UtCcb_Get_UseRequest            ( void );
static void                 UtCcb_Run_Task                  ( uint32_t taskCnt );
#endif /* CCB */

#if defined(UT_CCB_SECURE_BUILD)
static void                 UtCcb_HwModel_CcopNotKept       ( void );
static void                 UtCcb_HwModel_RefTagNotKept     ( void );
#endif /* UT_CCB_SECURE_BUILD */

/* ========================= SYMBOLIC CONSTANTS ============================= */

/** Expected version of the module */
#define UT_CCB_VERSION_MAJOR                ( 0u )
#define UT_CCB_VERSION_MINOR                ( 1u )
#define UT_CCB_VERSION_PATCH                ( 0u )

/** Operand sizes of the test curves (bytes) */
#define UT_CCB_SIZE_P256                    ( 32u )
#define UT_CCB_SIZE_P384                    ( 48u )
#define UT_CCB_SIZE_RSA1024                 ( 128u )
#define UT_CCB_SIZE_ECC_TOO_BIG             ( 81u )
#define UT_CCB_SIZE_RSA_TOO_BIG             ( 521u )

/** Blob sizes: IV 12 + encrypted (secret + zeroed word, rounded up to 16) + tag 16 */
#define UT_CCB_BLOB_SIZE_P256               ( 76u )
#define UT_CCB_BLOB_SIZE_P384               ( 92u )
#define UT_CCB_BLOB_SIZE_RSA1024            ( 300u )

/** Size of the buffers of the tests */
#define UT_CCB_BUFFER_SIZE                  ( 128u )
#define UT_CCB_BLOB_BUFFER_SIZE             ( 320u )

/** Operation codes of CCB_CR (RM0517, section 42.7.1) */
#define UT_CCB_CCOP_ECDSA_CREATE_RNG        ( 0xC2u )
#define UT_CCB_CCOP_ECDSA_CREATE_CPU        ( 0xC0u )
#define UT_CCB_CCOP_ECDSA_USE               ( 0xC3u )
#define UT_CCB_CCOP_ECC_CREATE_RNG          ( 0x82u )
#define UT_CCB_CCOP_ECC_USE                 ( 0x81u )
#define UT_CCB_CCOP_MOD_EXP_CREATE          ( 0x44u )
#define UT_CCB_CCOP_MOD_EXP_USE             ( 0x45u )

/** Error codes of CCB_SR.OPERR used by the tests */
#define UT_CCB_OPERR_IV_TRIVIAL             ( 0x09u )
#define UT_CCB_OPERR_TAG_MISMATCH           ( 0x0Cu )
#define UT_CCB_OPERR_OTHER                  ( 0x1Fu )

/** Count of the stages of a blob creation and of a blob usage */
#define UT_CCB_STAGE_CNT_CREATE             ( 4u )
#define UT_CCB_STAGE_CNT_USE                ( 5u )

/** Indexes of the stages in the log of the stage executor, counts of the executed stages at a failure */
#define UT_CCB_LOG_PREPARE                  ( 0u )
#define UT_CCB_LOG_HEADER                   ( 1u )
#define UT_CCB_LOG_PAYLOAD                  ( 2u )
#define UT_CCB_LOG_FINAL                    ( 3u )
#define UT_CCB_LOG_EXECUTE                  ( 4u )
#define UT_CCB_STAGE_CNT_AT_PAYLOAD         ( UT_CCB_LOG_PAYLOAD + 1u )

/** Size of the imported secret of the modular exponentiation (exponent + phi) */
#define UT_CCB_RSA_SECRET_FACTOR            ( 2u )

/** Words of the reference tag 0x00 ... 0x0F as the bridge takes them (little-endian) */
#define UT_CCB_TAG_WORD0                    ( 0x03020100u )
#define UT_CCB_TAG_WORD1                    ( 0x07060504u )
#define UT_CCB_TAG_WORD2                    ( 0x0B0A0908u )
#define UT_CCB_TAG_WORD3                    ( 0x0F0E0D0Cu )

/** Count of the completion callbacks after the first and the second sequence of a test */
#define UT_CCB_CALLBACK_SECOND              ( 2u )

/** Size of the log of the stages */
#define UT_CCB_STAGE_LOG_SIZE               ( 8u )

/** Offset of the tag in the blob of a P-256 operation */
#define UT_CCB_TAG_OFFSET_P256              ( UT_CCB_BLOB_SIZE_P256 - CCB_BLOB_TAG_BYTES )

/** Tamper bits of the status register used by the tests and their mask in the module */
#define UT_CCB_TAMPER_SAES_0_AND_PKA_0      ( 0x14u )

/** Size of the digest of the tests */
#define UT_CCB_DIGEST_SIZE                  ( 32u )

/* ========================== LOCAL VARIABLES =============================== */

#if defined(CCB)
/** Operand of the test curves (every curve pointer points to it) */
static pka_Data_t       utCcb_Operand[ UT_CCB_BUFFER_SIZE ];

/** State of the chain returned by the mocks */
static pka_State_t         utCcb_PkaState;
static sAes_State_t        utCcb_SAesState;
static rng_FunctionState_t utCcb_RngState;

/** Buffers of the requests */
static ccb_Data_t              utCcb_Blob[ UT_CCB_BLOB_BUFFER_SIZE ];
static pka_Data_t              utCcb_CoordX[ UT_CCB_BUFFER_SIZE ];
static pka_Data_t              utCcb_CoordY[ UT_CCB_BUFFER_SIZE ];
static ccb_Data_t              utCcb_Digest[ UT_CCB_DIGEST_SIZE ];
static ccb_Data_t              utCcb_ImportKey[ UT_CCB_BUFFER_SIZE ];
static pka_EccPoint_t          utCcb_Point;
static pka_EcdsaSignature_t    utCcb_Signature;

/** Record of the stage executor */
static ccb_Stage_t             utCcb_StageLog[ UT_CCB_STAGE_LOG_SIZE ];
static uint32_t                utCcb_RefTagLog[ UT_CCB_STAGE_LOG_SIZE ];
static uint32_t                utCcb_StageCnt;
static ccb_Stage_t             utCcb_FailStage;
static ccb_Result_t            utCcb_FailResult;
static const ccb_BlobCreateRequest_t * utCcb_LastCreate;
static const ccb_BlobUseRequest_t    * utCcb_LastUse;

/** Record of the completion callback */
static uint32_t                utCcb_CallbackCnt;
static ccb_Result_t            utCcb_CallbackResult;
#endif /* CCB */

/* ============================ TEST FIXTURE ================================ */

void setUp( void )
{
    TEST_ASSERT_EQUAL( REGMEM_REQUEST_OK, RegMem_Reset() );

#if defined(CCB)
    utCcb_PkaState  = PKA_STATE_IDLE;
    utCcb_SAesState = SAES_STATE_IDLE;
    utCcb_RngState  = RNG_FUNCTION_ACTIVE;
    utCcb_StageCnt       = 0u;
    utCcb_FailStage      = CCB_STAGE_UNUSED;
    utCcb_FailResult     = CCB_RESULT_OK;
    utCcb_LastCreate     = CCB_NULL_PTR;
    utCcb_LastUse        = CCB_NULL_PTR;
    utCcb_CallbackCnt    = 0u;
    utCcb_CallbackResult = CCB_RESULT_NONE;
#endif /* CCB */
}


void tearDown( void )
{
    /* Mocks are verified by generated runner */
}

/* ========================== MODULE VERSION ================================ */

/**
 * \brief   Ccb_Get_ModuleVersion() returns version of the module.
 *
 * \details Reads the module version structure (also on a line without the CCB).
 *
 * \par Expected results
 * - Version is 0.1.0 (Major 0, Minor 1, Patch 0).
 */
void Ut_Ccb_Get_ModuleVersion_ReturnsVersion( void )
{
    ccb_ModuleVersion_t version = Ccb_Get_ModuleVersion();

    TEST_ASSERT_EQUAL_UINT8( UT_CCB_VERSION_MAJOR, version.Major );
    TEST_ASSERT_EQUAL_UINT8( UT_CCB_VERSION_MINOR, version.Minor );
    TEST_ASSERT_EQUAL_UINT8( UT_CCB_VERSION_PATCH, version.Patch );
}

/* ====================== PERIPHERAL MISSING (NO CCB) ======================= */

/**
 * \brief   Every function of the module returns the module error on a line without the CCB.
 *
 * \details Calls every public function with valid parameters. The test is ignored on the lines with the CCB.
 *
 * \par Expected results
 * - Every function returns \ref CCB_REQUEST_ERROR, \ref Ccb_Task does nothing.
 * - No output parameter is written.
 */
void Ut_Ccb_AllFunctions_NoPeripheral_ReturnError( void )
{
#if defined(CCB)
    TEST_IGNORE_MESSAGE( "Line with the CCB: the peripheral tests run" );
#else
    ccb_Config_t            config       = { CCB_XFER_MODE_POLL, CCB_NULL_PTR, CCB_NULL_PTR };
    ccb_FunctionState_t     supported    = CCB_FUNCTION_INACTIVE;
    ccb_Size_t              blobSize     = 0u;
    ccb_State_t             state        = CCB_STATE_IDLE;
    ccb_Result_t            result       = CCB_RESULT_OK;
    ccb_TamperMask_t        tamperFlags  = CCB_TAMPER_ALL;
    pka_Curve_t             curve        = { CCB_NULL_PTR, CCB_NULL_PTR, PKA_SIGN_POSITIVE, CCB_NULL_PTR, CCB_NULL_PTR, CCB_NULL_PTR, CCB_NULL_PTR, UT_CCB_SIZE_P256 };
    ccb_BlobCreateRequest_t createReq    = { CCB_OP_ECDSA_SIGN, &curve, CCB_KEY_GENERATE, CCB_NULL_PTR, 0u, CCB_NULL_PTR, 0u, CCB_NULL_PTR };
    ccb_BlobUseRequest_t    useReq       = { CCB_OP_ECDSA_SIGN, &curve, CCB_NULL_PTR, 0u, CCB_NULL_PTR, 0u,
                                             CCB_NULL_PTR, CCB_NULL_PTR, CCB_NULL_PTR, CCB_NULL_PTR, CCB_NULL_PTR };

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Init( &config ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Deinit() );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_DefaultConfig( &config ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_Capability( CCB_OP_ECDSA_SIGN, &supported ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_BlobSize( CCB_OP_ECDSA_SIGN, &curve, &blobSize ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &createReq ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( &useReq ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_Abort() );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_Result( &result ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_TamperFlags( &tamperFlags ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_Reset() );

    Ccb_Task();

    TEST_ASSERT_EQUAL( CCB_FUNCTION_INACTIVE, supported );
    TEST_ASSERT_EQUAL_UINT16( 0u, blobSize );
    TEST_ASSERT_EQUAL( CCB_STATE_IDLE, state );
    TEST_ASSERT_EQUAL( CCB_RESULT_OK, result );
    TEST_ASSERT_EQUAL_UINT32( CCB_TAMPER_ALL, tamperFlags );
#endif /* CCB */
}

/* =========================== DEFAULT CONFIG =============================== */

/**
 * \brief   Ccb_Get_DefaultConfig() fills the default configuration.
 *
 * \details Fills a configuration set to other values.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_OK, polling, no callback and no stage executor.
 */
void Ut_Ccb_Get_DefaultConfig_FillsDefaults( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "Line without the CCB" );
#else
    ccb_Config_t config = UtCcb_Get_Config();

    config.XferMode = CCB_XFER_MODE_UNUSED;

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_DefaultConfig( &config ) );
    TEST_ASSERT_EQUAL( CCB_XFER_MODE_POLL, config.XferMode );
    TEST_ASSERT_NULL( config.CompleteCallback );
    TEST_ASSERT_NULL( config.ChainStage );
#endif /* CCB */
}


/**
 * \brief   Ccb_Get_DefaultConfig() rejects a CCB_NULL_PTR pointer.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_ERROR.
 */
void Ut_Ccb_Get_DefaultConfig_NullPointer_ReturnsError( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "Line without the CCB" );
#else
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_DefaultConfig( CCB_NULL_PTR ) );
#endif /* CCB */
}

/* ============================== CAPABILITY ================================ */

/**
 * \brief   Ccb_Get_Capability() reports the three operations as supported.
 *
 * \par Expected results
 * - ECDSA signature, ECC scalar multiplication and modular exponentiation are supported.
 * - The invalid operation and a CCB_NULL_PTR pointer give \ref CCB_REQUEST_ERROR.
 */
void Ut_Ccb_Get_Capability_Operations_Supported( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "Line without the CCB" );
#else
    ccb_FunctionState_t supported = CCB_FUNCTION_INACTIVE;

    for( uint32_t operation = 0u; (uint32_t)CCB_OP_UNUSED > operation; operation++ )
    {
        supported = CCB_FUNCTION_INACTIVE;

        TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_Capability( (ccb_Operation_t)operation, &supported ) );
        TEST_ASSERT_EQUAL( CCB_FUNCTION_ACTIVE, supported );
    }

    supported = CCB_FUNCTION_INACTIVE;

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_Capability( CCB_OP_UNUSED, &supported ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_Capability( CCB_OP_ECDSA_SIGN, CCB_NULL_PTR ) );
    TEST_ASSERT_EQUAL( CCB_FUNCTION_INACTIVE, supported );
#endif /* CCB */
}

/* ============================== BLOB SIZE ================================= */

/**
 * \brief   Ccb_Get_BlobSize() calculates the blob size of the operations.
 *
 * \details IV 12 B + encrypted secret (secret + 8 B zeroed word rounded up to 16 B) + tag 16 B.
 *
 * \par Expected results
 * - P-256 ECDSA and ECC: 76 B, P-384: 92 B, 1024-bit modular exponentiation (exponent + phi): 300 B.
 */
void Ut_Ccb_Get_BlobSize_Operations_ReturnsSize( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "Line without the CCB" );
#else
    ccb_Size_t  blobSize = 0u;
    pka_Curve_t curve256 = UtCcb_Get_Curve( UT_CCB_SIZE_P256 );
    pka_Curve_t curve384 = UtCcb_Get_Curve( UT_CCB_SIZE_P384 );
    pka_Curve_t curveRsa = UtCcb_Get_Curve( UT_CCB_SIZE_RSA1024 );

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_BlobSize( CCB_OP_ECDSA_SIGN, &curve256, &blobSize ) );
    TEST_ASSERT_EQUAL_UINT16( UT_CCB_BLOB_SIZE_P256, blobSize );

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_BlobSize( CCB_OP_ECC_SCALAR_MUL, &curve256, &blobSize ) );
    TEST_ASSERT_EQUAL_UINT16( UT_CCB_BLOB_SIZE_P256, blobSize );

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_BlobSize( CCB_OP_ECDSA_SIGN, &curve384, &blobSize ) );
    TEST_ASSERT_EQUAL_UINT16( UT_CCB_BLOB_SIZE_P384, blobSize );

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_BlobSize( CCB_OP_MOD_EXP, &curveRsa, &blobSize ) );
    TEST_ASSERT_EQUAL_UINT16( UT_CCB_BLOB_SIZE_RSA1024, blobSize );
#endif /* CCB */
}


/**
 * \brief   Ccb_Get_BlobSize() rejects an invalid operation, curve or pointer.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_ERROR for the invalid operation, a CCB_NULL_PTR curve, a CCB_NULL_PTR output pointer, a curve
 *   with a CCB_NULL_PTR pointer, a zero size, a size over the limit of the PKA (80 B ECC, 520 B RSA).
 * - The output is not written.
 */
void Ut_Ccb_Get_BlobSize_InvalidParameters_ReturnsError( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "Line without the CCB" );
#else
    ccb_Size_t  blobSize = 0u;
    pka_Curve_t curve    = UtCcb_Get_Curve( UT_CCB_SIZE_P256 );
    pka_Curve_t bad      = curve;

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_BlobSize( CCB_OP_UNUSED, &curve, &blobSize ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_BlobSize( CCB_OP_ECDSA_SIGN, CCB_NULL_PTR, &blobSize ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_BlobSize( CCB_OP_ECDSA_SIGN, &curve, CCB_NULL_PTR ) );

    bad.Gy = CCB_NULL_PTR;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_BlobSize( CCB_OP_ECDSA_SIGN, &bad, &blobSize ) );

    bad           = curve;
    bad.SizeBytes = 0u;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_BlobSize( CCB_OP_ECDSA_SIGN, &bad, &blobSize ) );

    bad.SizeBytes = UT_CCB_SIZE_ECC_TOO_BIG;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_BlobSize( CCB_OP_ECC_SCALAR_MUL, &bad, &blobSize ) );

    bad.SizeBytes = UT_CCB_SIZE_RSA_TOO_BIG;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_BlobSize( CCB_OP_MOD_EXP, &bad, &blobSize ) );

    bad.Modulus = CCB_NULL_PTR;
    bad.SizeBytes = UT_CCB_SIZE_RSA1024;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_BlobSize( CCB_OP_MOD_EXP, &bad, &blobSize ) );

    TEST_ASSERT_EQUAL_UINT16( 0u, blobSize );
#endif /* CCB */
}

/* ================================== INIT ================================== */

/**
 * \brief   Ccb_Init() initializes the module (nonsecure state build: no register is written).
 *
 * \details The state of the chain is checked, the clock is enabled. The nonsecure build does not
 *          write the bridge, the control register keeps its value.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_OK, the state is idle, the result none, CCB_CR is not written.
 * - Ignored in the secure state build.
 */
void Ut_Ccb_Init_Nonsecure_NoRegisterWrite( void )
{
#if !defined(CCB) || \
    defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the nonsecure state build on a line with the CCB" );
#else
    ccb_State_t  state  = CCB_STATE_UNINIT;
    ccb_Result_t result = CCB_RESULT_OK;

    CCB->CR = CCB_CR_CCOP;

    UtCcb_Expect_Init();

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Init( &(ccb_Config_t){ CCB_XFER_MODE_POLL, CCB_NULL_PTR, UtCcb_ChainStage } ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_IDLE, state );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_Result( &result ) );
    TEST_ASSERT_EQUAL( CCB_RESULT_NONE, result );
    TEST_ASSERT_EQUAL_UINT32( CCB_CR_CCOP, CCB->CR );
#endif
}


/**
 * \brief   Ccb_Init() resets the bridge (secure state build).
 *
 * \details Preliminary step of every protected operation: IPRST is set and cleared when the bridge is
 *          idle. The status is preset with the rests of an operation, the reset does not touch the
 *          emulated read-only register.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_OK, CCB_CR is zero (IPRST cleared, no operation selected), the state is idle.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Init_Secure_ResetsBridge( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    ccb_State_t state = CCB_STATE_UNINIT;

    CCB->CR = CCB_CR_CCOP;

    UtCcb_Expect_Init();

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Init( &(ccb_Config_t){ CCB_XFER_MODE_POLL, CCB_NULL_PTR, UtCcb_ChainStage } ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_IDLE, state );
    TEST_ASSERT_EQUAL_UINT32( 0u, CCB->CR );
#endif
}


/**
 * \brief   Ccb_Init() deinitializes the module when the status shows an error after the reset (secure build).
 *
 * \details The status register has an error code, the bridge does not become clean.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_ERROR, the clock is disabled again, the state is uninitialized.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Init_Secure_ErrorAfterReset_DeinitsModule( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    ccb_State_t state = CCB_STATE_IDLE;

    CCB->SR = ( UT_CCB_OPERR_OTHER << CCB_SR_OPERR_Pos );

    UtCcb_Expect_Init();
    Rcc_Set_PeriphInactive_ExpectAndReturn( RCC_PERIPH_CCB, RCC_REQUEST_OK );

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Init( &(ccb_Config_t){ CCB_XFER_MODE_POLL, CCB_NULL_PTR, UtCcb_ChainStage } ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_UNINIT, state );
#endif
}


/**
 * \brief   Ccb_Init() rejects an invalid configuration without a call of another module.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_ERROR for a CCB_NULL_PTR configuration and for the invalid transfer mode.
 * - The mocks are not called, the state stays uninitialized.
 */
void Ut_Ccb_Init_InvalidConfig_ReturnsError( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "Line without the CCB" );
#else
    ccb_State_t  state  = CCB_STATE_IDLE;
    ccb_Config_t config = UtCcb_Get_Config();

    config.XferMode = CCB_XFER_MODE_UNUSED;

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Init( CCB_NULL_PTR ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Init( &config ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_UNINIT, state );
#endif /* CCB */
}


/**
 * \brief   Ccb_Init() requires the PKA, the SAES and the RNG of the chain to be ready.
 *
 * \details Each of the three is not ready in turn (the PKA and the SAES uninitialized, the RNG inactive).
 *
 * \par Expected results
 * - \ref CCB_REQUEST_ERROR every time, the clock of the CCB is not enabled, the state stays uninitialized.
 */
void Ut_Ccb_Init_ChainNotReady_ReturnsError( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "Line without the CCB" );
#else
    ccb_State_t  state  = CCB_STATE_IDLE;
    ccb_Config_t config = UtCcb_Get_Config();

    UtCcb_Expect_Chain( PKA_STATE_UNINIT, SAES_STATE_IDLE, RNG_FUNCTION_ACTIVE );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Init( &config ) );

    UtCcb_Expect_Chain( PKA_STATE_IDLE, SAES_STATE_UNINIT, RNG_FUNCTION_ACTIVE );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Init( &config ) );

    UtCcb_Expect_Chain( PKA_STATE_IDLE, SAES_STATE_IDLE, RNG_FUNCTION_INACTIVE );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Init( &config ) );

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_UNINIT, state );
#endif /* CCB */
}


/**
 * \brief   Ccb_Init() reports a failure of the clock of the CCB.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_ERROR, the state is uninitialized, the clock is not disabled (it was not enabled).
 */
void Ut_Ccb_Init_ClockError_ReturnsError( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "Line without the CCB" );
#else
    ccb_State_t  state  = CCB_STATE_IDLE;
    ccb_Config_t config = UtCcb_Get_Config();

    UtCcb_Expect_Chain( PKA_STATE_IDLE, SAES_STATE_IDLE, RNG_FUNCTION_ACTIVE );
    Rcc_Set_PeriphActive_ExpectAndReturn( RCC_PERIPH_CCB, RCC_REQUEST_ERROR );

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Init( &config ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_UNINIT, state );
#endif /* CCB */
}


/**
 * \brief   Ccb_Init() rejects a second initialization.
 *
 * \par Expected results
 * - The second call returns \ref CCB_REQUEST_ERROR without a call of another module, the module stays idle.
 */
void Ut_Ccb_Init_AlreadyInitialized_ReturnsError( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "Line without the CCB" );
#else
    ccb_State_t  state  = CCB_STATE_UNINIT;
    ccb_Config_t config = UtCcb_Get_Config();

    UtCcb_Init_Default();

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Init( &config ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_IDLE, state );
#endif /* CCB */
}

/* ================================= DEINIT ================================= */

/**
 * \brief   Ccb_Deinit() disables the clock and removes the runtime data.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_OK, the state and the result are uninitialized (the getters report the error).
 */
void Ut_Ccb_Deinit_Initialized_DisablesClock( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "Line without the CCB" );
#else
    ccb_State_t  state  = CCB_STATE_IDLE;
    ccb_Result_t result = CCB_RESULT_OK;

    UtCcb_Init_Default();

    Rcc_Set_PeriphInactive_ExpectAndReturn( RCC_PERIPH_CCB, RCC_REQUEST_OK );

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Deinit() );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_UNINIT, state );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_Result( &result ) );
#endif /* CCB */
}


/**
 * \brief   Ccb_Deinit() of a module which is not initialized touches nothing.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_OK, no call of the RCC mock, CCB_CR keeps its value.
 */
void Ut_Ccb_Deinit_NotInitialized_NoAction( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "Line without the CCB" );
#else
    CCB->CR = CCB_CR_CCOP;

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Deinit() );
    TEST_ASSERT_EQUAL_UINT32( CCB_CR_CCOP, CCB->CR );
#endif /* CCB */
}


/**
 * \brief   Ccb_Deinit() reports a failure of the clock but deinitializes the module.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_ERROR, the state is uninitialized.
 */
void Ut_Ccb_Deinit_ClockError_ReturnsError( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "Line without the CCB" );
#else
    ccb_State_t state = CCB_STATE_IDLE;

    UtCcb_Init_Default();

    Rcc_Set_PeriphInactive_ExpectAndReturn( RCC_PERIPH_CCB, RCC_REQUEST_ERROR );

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Deinit() );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_UNINIT, state );
#endif /* CCB */
}

/* ============================ STATE AND RESULT ============================ */

/**
 * \brief   Ccb_Get_State() and Ccb_Get_Result() reject a CCB_NULL_PTR pointer.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_ERROR for both.
 */
void Ut_Ccb_Get_StateResult_NullPointer_ReturnsError( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "Line without the CCB" );
#else
    UtCcb_Init_Default();

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_State( CCB_NULL_PTR ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_Result( CCB_NULL_PTR ) );
#endif /* CCB */
}

/* ============================ TAMPER FLAGS ================================ */

/**
 * \brief   Ccb_Get_TamperFlags() returns the tamper events of the status register.
 *
 * \details Tamper events 2 (SAES) and 4 (PKA) are preset, the event 5 not.
 *
 * \par Expected results
 * - The mask has the bits of \ref CCB_TAMPER_SAES_0 and \ref CCB_TAMPER_PKA_0 only.
 * - A module which is not initialized and a CCB_NULL_PTR pointer give \ref CCB_REQUEST_ERROR.
 */
void Ut_Ccb_Get_TamperFlags_Events_ReturnsMask( void )
{
#if !defined(CCB)
    TEST_IGNORE_MESSAGE( "Line without the CCB" );
#else
    ccb_TamperMask_t tamperFlags = CCB_TAMPER_NONE;

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_TamperFlags( &tamperFlags ) );

    UtCcb_Init_Default();

    CCB->SR = ( CCB_SR_TAMP_EVT2 | CCB_SR_TAMP_EVT4 );

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_TamperFlags( &tamperFlags ) );
    TEST_ASSERT_EQUAL_UINT32( UT_CCB_TAMPER_SAES_0_AND_PKA_0, tamperFlags );
    TEST_ASSERT_EQUAL_UINT32( ( CCB_TAMPER_SAES_0 | CCB_TAMPER_PKA_0 ), tamperFlags );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Get_TamperFlags( CCB_NULL_PTR ) );
#endif /* CCB */
}

/* ================================== RESET ================================= */

/**
 * \brief   Ccb_Set_Reset() resets the bridge (secure state build).
 *
 * \details CCB_CR holds an operation, the reset sets IPRST and clears it when the bridge is idle.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_OK, CCB_CR is zero.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Set_Reset_Secure_ResetsBridge( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    UtCcb_Init_Default();

    CCB->CR = UT_CCB_CCOP_ECDSA_USE;

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_Reset() );
    TEST_ASSERT_EQUAL_UINT32( 0u, CCB->CR );
#endif
}


/**
 * \brief   Ccb_Set_Reset() fails when the bridge does not become idle (secure state build).
 *
 * \details CCB_BUSY stays set, the bounded wait ends.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_ERROR, IPRST stays set in CCB_CR.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Set_Reset_Secure_BusyTimeout_ReturnsError( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    UtCcb_Init_Default();

    CCB->SR = CCB_SR_BUSY;

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_Reset() );
    TEST_ASSERT_EQUAL_UINT32( CCB_CR_IPRST, CCB->CR );
#endif
}


/**
 * \brief   Ccb_Set_Reset() and Ccb_Set_Abort() do nothing in the nonsecure state build.
 *
 * \details The control register holds a sentinel value.
 *
 * \par Expected results
 * - Both return \ref CCB_REQUEST_ERROR, CCB_CR keeps the value.
 * - Ignored in the secure state build.
 */
void Ut_Ccb_SetResetAbort_Nonsecure_ReturnsError( void )
{
#if !defined(CCB) || \
    defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the nonsecure state build on a line with the CCB" );
#else
    UtCcb_Init_Default();

    CCB->CR = CCB_CR_CCOP;

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_Reset() );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_Abort() );
    TEST_ASSERT_EQUAL_UINT32( CCB_CR_CCOP, CCB->CR );
#endif
}

/* ============================= BLOB CREATION ============================== */

/**
 * \brief   Ccb_Set_BlobCreate() and Ccb_Set_BlobUse() are refused in the nonsecure state build.
 *
 * \details Valid requests, the control register holds a sentinel value.
 *
 * \par Expected results
 * - Both return \ref CCB_REQUEST_ERROR, CCB_CR keeps the value, the module stays idle.
 * - Ignored in the secure state build.
 */
void Ut_Ccb_SetBlob_Nonsecure_ReturnsError( void )
{
#if !defined(CCB) || \
    defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the nonsecure state build on a line with the CCB" );
#else
    ccb_State_t             state     = CCB_STATE_BUSY;
    pka_Curve_t             curve     = UtCcb_Get_Curve( UT_CCB_SIZE_P256 );
    ccb_Data_t              blob[ UT_CCB_BLOB_SIZE_P256 ];
    pka_Data_t              coordX[ UT_CCB_SIZE_P256 ];
    pka_Data_t              coordY[ UT_CCB_SIZE_P256 ];
    pka_EccPoint_t          point     = { coordX, coordY };
    ccb_BlobCreateRequest_t createReq = { CCB_OP_ECDSA_SIGN, &curve, CCB_KEY_GENERATE, CCB_NULL_PTR, 0u,
                                          blob, UT_CCB_BLOB_SIZE_P256, &point };
    ccb_BlobUseRequest_t    useReq    = { CCB_OP_ECC_SCALAR_MUL, &curve, blob, UT_CCB_BLOB_SIZE_P256, CCB_NULL_PTR, 0u,
                                          &point, CCB_NULL_PTR, CCB_NULL_PTR, &point, CCB_NULL_PTR };

    UtCcb_Init_Default();

    CCB->CR = CCB_CR_CCOP;

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &createReq ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( &useReq ) );
    TEST_ASSERT_EQUAL_UINT32( CCB_CR_CCOP, CCB->CR );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_IDLE, state );
#endif
}


/**
 * \brief   Ccb_Set_BlobCreate() selects the operation code of the bridge and starts the sequence.
 *
 * \details The operation and the origin of the key select the code: ECDSA generated / imported, ECC
 *          generated, modular exponentiation imported (secure state build).
 *
 * \par Expected results
 * - \ref CCB_REQUEST_OK, CCB_CR holds 0xC2 (ECDSA, RNG key), 0xC0 (ECDSA, imported key), 0x82 (ECC, RNG
 *   key), 0x44 (modular exponentiation), the state is busy, no stage was executed yet.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Set_BlobCreate_Operations_SelectsOperationCode( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    ccb_State_t             state   = CCB_STATE_IDLE;
    ccb_BlobCreateRequest_t request = UtCcb_Get_CreateRequest();

    UtCcb_Init_Default();

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobCreate( &request ) );
    TEST_ASSERT_EQUAL_UINT32( UT_CCB_CCOP_ECDSA_CREATE_RNG, CCB->CR );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_BUSY, state );
    TEST_ASSERT_EQUAL_UINT32( 0u, utCcb_StageCnt );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_Abort() );

    request.Source        = CCB_KEY_IMPORT;
    request.ImportKey     = utCcb_ImportKey;
    request.ImportKeySize = UT_CCB_SIZE_P256;
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobCreate( &request ) );
    TEST_ASSERT_EQUAL_UINT32( UT_CCB_CCOP_ECDSA_CREATE_CPU, CCB->CR );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_Abort() );

    request.Operation     = CCB_OP_ECC_SCALAR_MUL;
    request.Source        = CCB_KEY_GENERATE;
    request.ImportKey     = CCB_NULL_PTR;
    request.ImportKeySize = 0u;
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobCreate( &request ) );
    TEST_ASSERT_EQUAL_UINT32( UT_CCB_CCOP_ECC_CREATE_RNG, CCB->CR );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_Abort() );
#endif
}


/**
 * \brief   Ccb_Set_BlobCreate() of the modular exponentiation takes the exponent and the phi value.
 *
 * \details 1024-bit operand: the imported secret has 256 bytes (exponent + phi), the blob 300 bytes.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_OK, CCB_CR holds 0x44.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Set_BlobCreate_ModExp_ImportsExponent( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    pka_Curve_t             curve   = UtCcb_Get_Curve( UT_CCB_SIZE_RSA1024 );
    ccb_BlobCreateRequest_t request = UtCcb_Get_CreateRequest();

    UtCcb_Init_Default();

    request.Operation     = CCB_OP_MOD_EXP;
    request.Curve         = &curve;
    request.Source        = CCB_KEY_IMPORT;
    request.ImportKey     = utCcb_ImportKey;
    request.ImportKeySize = ( UT_CCB_RSA_SECRET_FACTOR * UT_CCB_SIZE_RSA1024 );
    request.BlobSize      = UT_CCB_BLOB_SIZE_RSA1024;
    request.PublicKey     = CCB_NULL_PTR;

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobCreate( &request ) );
    TEST_ASSERT_EQUAL_UINT32( UT_CCB_CCOP_MOD_EXP_CREATE, CCB->CR );
#endif
}


/**
 * \brief   Ccb_Set_BlobCreate() rejects an invalid request before any register is written.
 *
 * \details CCB_CR holds a sentinel value (the bridge is idle). Every case breaks one item of a valid request:
 *          CCB_NULL_PTR request, invalid operation, CCB_NULL_PTR curve, invalid key origin, generated RSA key, imported
 *          key missing, wrong size of the imported key, CCB_NULL_PTR blob, small blob buffer, missing public key.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_ERROR for every case, CCB_CR keeps the value, the module stays idle.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Set_BlobCreate_InvalidRequest_ReturnsError( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    ccb_State_t             state    = CCB_STATE_BUSY;
    pka_Curve_t             curveRsa = UtCcb_Get_Curve( UT_CCB_SIZE_RSA1024 );
    ccb_BlobCreateRequest_t good     = UtCcb_Get_CreateRequest();
    ccb_BlobCreateRequest_t bad      = good;
    pka_EccPoint_t          noY      = { utCcb_CoordX, CCB_NULL_PTR };

    UtCcb_Init_Default();

    CCB->CR = CCB_CR_CCOP;

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( CCB_NULL_PTR ) );

    bad.Operation = CCB_OP_UNUSED;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &bad ) );

    bad       = good;
    bad.Curve = CCB_NULL_PTR;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &bad ) );

    bad        = good;
    bad.Source = CCB_KEY_UNUSED;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &bad ) );

    bad           = good;
    bad.Operation = CCB_OP_MOD_EXP;
    bad.Curve     = &curveRsa;
    bad.BlobSize  = UT_CCB_BLOB_SIZE_RSA1024;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &bad ) );

    bad        = good;
    bad.Source = CCB_KEY_IMPORT;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &bad ) );

    bad.ImportKey     = utCcb_ImportKey;
    bad.ImportKeySize = ( UT_CCB_SIZE_P256 - 1u );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &bad ) );

    bad      = good;
    bad.Blob = CCB_NULL_PTR;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &bad ) );

    bad          = good;
    bad.BlobSize = ( UT_CCB_BLOB_SIZE_P256 - 1u );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &bad ) );

    bad           = good;
    bad.PublicKey = CCB_NULL_PTR;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &bad ) );

    bad.PublicKey = &noY;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &bad ) );

    TEST_ASSERT_EQUAL_UINT32( CCB_CR_CCOP, CCB->CR );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_IDLE, state );
#endif
}


/**
 * \brief   Ccb_Set_BlobCreate() is refused when the module cannot start a sequence.
 *
 * \details Cases: module not initialized, no stage executor, the module is busy, the bridge is busy,
 *          the bridge reports an error code, the bridge reports a tamper event.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_ERROR for every case, CCB_CR keeps the sentinel value.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Set_BlobCreate_NotReady_ReturnsError( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    ccb_BlobCreateRequest_t request = UtCcb_Get_CreateRequest();
    ccb_Config_t            config  = UtCcb_Get_Config();

    CCB->CR = CCB_CR_CCOP;

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &request ) );

    config.ChainStage = CCB_NULL_PTR;
    UtCcb_Expect_Init();
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Init( &config ) );
    CCB->CR = CCB_CR_CCOP;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &request ) );
    Rcc_Set_PeriphInactive_ExpectAndReturn( RCC_PERIPH_CCB, RCC_REQUEST_OK );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Deinit() );

    UtCcb_Init_Default();

    CCB->SR = CCB_SR_BUSY;
    CCB->CR = CCB_CR_CCOP;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &request ) );

    CCB->SR = ( UT_CCB_OPERR_OTHER << CCB_SR_OPERR_Pos );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &request ) );

    CCB->SR = CCB_SR_TAMP_EVT0;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &request ) );

    CCB->SR = 0u;
    TEST_ASSERT_EQUAL_UINT32( CCB_CR_CCOP, CCB->CR );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobCreate( &request ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &request ) );
#endif
}


/**
 * \brief   Ccb_Set_BlobCreate() fails when the bridge does not accept the operation.
 *
 * \details The HW model of RegMem keeps the operation field of CCB_CR zero (the hardware ignores the write).
 *
 * \par Expected results
 * - \ref CCB_REQUEST_ERROR, the module stays idle.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Set_BlobCreate_OperationNotKept_ReturnsError( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    ccb_State_t             state   = CCB_STATE_BUSY;
    ccb_BlobCreateRequest_t request = UtCcb_Get_CreateRequest();

    UtCcb_Init_Default();

    TEST_ASSERT_EQUAL( REGMEM_REQUEST_OK, RegMem_Set_ModelActive( UtCcb_HwModel_CcopNotKept ) );

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobCreate( &request ) );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_IDLE, state );
#endif
}


/**
 * \brief   A blob creation runs the stages in the order of the hardware and ends with the reset of the bridge.
 *
 * \details The task is called once per stage. The stage executor is a stub which returns OK.
 *
 * \par Expected results
 * - The stages are prepare, header, payload, final (four calls of \ref Ccb_Task), the stub gets the creation
 *   request and no usage request, the reference tag registers are not written.
 * - After the last stage CCB_CR is zero (reset), the state is idle, the callback was called once with
 *   \ref CCB_RESULT_OK and \ref Ccb_Get_Result returns it.
 * - An additional call of the task does nothing.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Task_BlobCreate_RunsStagesInOrder( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    ccb_State_t             state   = CCB_STATE_BUSY;
    ccb_Result_t            result  = CCB_RESULT_NONE;
    ccb_BlobCreateRequest_t request = UtCcb_Get_CreateRequest();

    UtCcb_Init_Default();

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobCreate( &request ) );

    UtCcb_Run_Task( UT_CCB_STAGE_CNT_CREATE );

    TEST_ASSERT_EQUAL_UINT32( UT_CCB_STAGE_CNT_CREATE, utCcb_StageCnt );
    TEST_ASSERT_EQUAL( CCB_STAGE_PREPARE, utCcb_StageLog[ UT_CCB_LOG_PREPARE ] );
    TEST_ASSERT_EQUAL( CCB_STAGE_HEADER,  utCcb_StageLog[ UT_CCB_LOG_HEADER ] );
    TEST_ASSERT_EQUAL( CCB_STAGE_PAYLOAD, utCcb_StageLog[ UT_CCB_LOG_PAYLOAD ] );
    TEST_ASSERT_EQUAL( CCB_STAGE_FINAL,   utCcb_StageLog[ UT_CCB_LOG_FINAL ] );
    TEST_ASSERT_NOT_NULL( utCcb_LastCreate );
    TEST_ASSERT_NULL( utCcb_LastUse );
    TEST_ASSERT_EQUAL_UINT32( 0u, utCcb_RefTagLog[ UT_CCB_LOG_FINAL ] );
    TEST_ASSERT_EQUAL_UINT32( 0u, CCB->CR );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_IDLE, state );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_Result( &result ) );
    TEST_ASSERT_EQUAL( CCB_RESULT_OK, result );
    TEST_ASSERT_EQUAL_UINT32( 1u, utCcb_CallbackCnt );
    TEST_ASSERT_EQUAL( CCB_RESULT_OK, utCcb_CallbackResult );

    Ccb_Task();

    TEST_ASSERT_EQUAL_UINT32( UT_CCB_STAGE_CNT_CREATE, utCcb_StageCnt );
    TEST_ASSERT_EQUAL_UINT32( 1u, utCcb_CallbackCnt );
#endif
}

/* ============================== BLOB USAGE ================================ */

/**
 * \brief   Ccb_Set_BlobUse() selects the operation code of the bridge.
 *
 * \details ECDSA signature, ECC scalar multiplication and modular exponentiation (secure state build).
 *
 * \par Expected results
 * - \ref CCB_REQUEST_OK and CCB_CR holds 0xC3, 0x81 and 0x45, the state is busy.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Set_BlobUse_Operations_SelectsOperationCode( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    ccb_State_t          state    = CCB_STATE_IDLE;
    pka_Curve_t          curveRsa = UtCcb_Get_Curve( UT_CCB_SIZE_RSA1024 );
    ccb_BlobUseRequest_t request  = UtCcb_Get_UseRequest();

    UtCcb_Init_Default();

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobUse( &request ) );
    TEST_ASSERT_EQUAL_UINT32( UT_CCB_CCOP_ECDSA_USE, CCB->CR );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_BUSY, state );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_Abort() );

    request.Operation   = CCB_OP_ECC_SCALAR_MUL;
    request.PeerPoint   = &utCcb_Point;
    request.ResultPoint = &utCcb_Point;
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobUse( &request ) );
    TEST_ASSERT_EQUAL_UINT32( UT_CCB_CCOP_ECC_USE, CCB->CR );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_Abort() );

    request.Operation = CCB_OP_MOD_EXP;
    request.Curve     = &curveRsa;
    request.BlobSize  = UT_CCB_BLOB_SIZE_RSA1024;
    request.Message   = utCcb_ImportKey;
    request.Result    = utCcb_ImportKey;
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobUse( &request ) );
    TEST_ASSERT_EQUAL_UINT32( UT_CCB_CCOP_MOD_EXP_USE, CCB->CR );
#endif
}


/**
 * \brief   Ccb_Set_BlobUse() rejects an invalid request before any register is written.
 *
 * \details CCB_CR holds a sentinel value. Every case breaks one item of a valid request: CCB_NULL_PTR request,
 *          invalid operation, CCB_NULL_PTR curve, CCB_NULL_PTR blob, a blob of another size (truncated), the ECDSA
 *          digest (CCB_NULL_PTR, zero, longer than the curve) and the signature buffer, the ECC points, the modular
 *          exponentiation buffers.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_ERROR for every case, CCB_CR keeps the value, the module stays idle.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Set_BlobUse_InvalidRequest_ReturnsError( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    ccb_State_t          state = CCB_STATE_BUSY;
    ccb_BlobUseRequest_t good  = UtCcb_Get_UseRequest();
    ccb_BlobUseRequest_t bad   = good;
    pka_EcdsaSignature_t noS   = { utCcb_CoordX, CCB_NULL_PTR };
    pka_EccPoint_t       noX   = { CCB_NULL_PTR, utCcb_CoordY };

    UtCcb_Init_Default();

    CCB->CR = CCB_CR_CCOP;

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( CCB_NULL_PTR ) );

    bad.Operation = CCB_OP_UNUSED;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( &bad ) );

    bad       = good;
    bad.Curve = CCB_NULL_PTR;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( &bad ) );

    bad      = good;
    bad.Blob = CCB_NULL_PTR;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( &bad ) );

    bad          = good;
    bad.BlobSize = ( UT_CCB_BLOB_SIZE_P256 - 1u );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( &bad ) );

    bad.BlobSize = ( UT_CCB_BLOB_SIZE_P256 + 1u );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( &bad ) );

    bad        = good;
    bad.Digest = CCB_NULL_PTR;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( &bad ) );

    bad            = good;
    bad.DigestSize = 0u;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( &bad ) );

    bad.DigestSize = ( UT_CCB_SIZE_P256 + 1u );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( &bad ) );

    bad           = good;
    bad.Signature = CCB_NULL_PTR;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( &bad ) );

    bad.Signature = &noS;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( &bad ) );

    bad             = good;
    bad.Operation   = CCB_OP_ECC_SCALAR_MUL;
    bad.PeerPoint   = &utCcb_Point;
    bad.ResultPoint = CCB_NULL_PTR;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( &bad ) );

    bad.PeerPoint   = &noX;
    bad.ResultPoint = &utCcb_Point;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( &bad ) );

    bad           = good;
    bad.Operation = CCB_OP_MOD_EXP;
    bad.Message   = CCB_NULL_PTR;
    bad.Result    = utCcb_ImportKey;
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_BlobUse( &bad ) );

    TEST_ASSERT_EQUAL_UINT32( CCB_CR_CCOP, CCB->CR );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_IDLE, state );
#endif
}


/**
 * \brief   A blob usage runs the stages including the execution and writes the reference tag of the blob.
 *
 * \details The last 16 bytes of the blob are the tag 0x00 ... 0x0F. The stub of the stage executor records
 *          the value of CCB_REFTAGR0 which it finds at each stage.
 *
 * \par Expected results
 * - The stages are prepare, header, payload, final, execute (five calls of \ref Ccb_Task), the stub gets the
 *   usage request and no creation request.
 * - CCB_REFTAGR0 is not written at the preparation stage and holds the first four bytes of the tag as a
 *   little-endian word (0x03020100) at the next stages, CCB_REFTAGR1 to CCB_REFTAGR3 the other words
 *   (0x07060504, 0x0B0A0908, 0x0F0E0D0C).
 * - After the last stage CCB_CR is zero (reset), the state is idle, the callback gets \ref CCB_RESULT_OK.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Task_BlobUse_WritesTagAndRunsStages( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    ccb_Result_t         result  = CCB_RESULT_NONE;
    ccb_BlobUseRequest_t request = UtCcb_Get_UseRequest();

    UtCcb_Init_Default();

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobUse( &request ) );

    UtCcb_Run_Task( UT_CCB_STAGE_CNT_USE );

    TEST_ASSERT_EQUAL_UINT32( UT_CCB_STAGE_CNT_USE, utCcb_StageCnt );
    TEST_ASSERT_EQUAL( CCB_STAGE_PREPARE, utCcb_StageLog[ UT_CCB_LOG_PREPARE ] );
    TEST_ASSERT_EQUAL( CCB_STAGE_HEADER,  utCcb_StageLog[ UT_CCB_LOG_HEADER ] );
    TEST_ASSERT_EQUAL( CCB_STAGE_PAYLOAD, utCcb_StageLog[ UT_CCB_LOG_PAYLOAD ] );
    TEST_ASSERT_EQUAL( CCB_STAGE_FINAL,   utCcb_StageLog[ UT_CCB_LOG_FINAL ] );
    TEST_ASSERT_EQUAL( CCB_STAGE_EXECUTE, utCcb_StageLog[ UT_CCB_LOG_EXECUTE ] );
    TEST_ASSERT_NULL( utCcb_LastCreate );
    TEST_ASSERT_NOT_NULL( utCcb_LastUse );
    TEST_ASSERT_EQUAL_UINT32( 0u, utCcb_RefTagLog[ UT_CCB_LOG_PREPARE ] );
    TEST_ASSERT_EQUAL_HEX32( UT_CCB_TAG_WORD0, utCcb_RefTagLog[ UT_CCB_LOG_HEADER ] );
    TEST_ASSERT_EQUAL_HEX32( UT_CCB_TAG_WORD0, CCB->REFTAGR[ 0u ] );
    TEST_ASSERT_EQUAL_HEX32( UT_CCB_TAG_WORD1, CCB->REFTAGR[ 1u ] );
    TEST_ASSERT_EQUAL_HEX32( UT_CCB_TAG_WORD2, CCB->REFTAGR[ UT_CCB_LOG_PAYLOAD ] );
    TEST_ASSERT_EQUAL_HEX32( UT_CCB_TAG_WORD3, CCB->REFTAGR[ UT_CCB_LOG_FINAL ] );
    TEST_ASSERT_EQUAL_UINT32( 0u, CCB->CR );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_Result( &result ) );
    TEST_ASSERT_EQUAL( CCB_RESULT_OK, result );
    TEST_ASSERT_EQUAL_UINT32( 1u, utCcb_CallbackCnt );
    TEST_ASSERT_EQUAL( CCB_RESULT_OK, utCcb_CallbackResult );
#endif
}


/**
 * \brief   A blob usage ends with an error when the reference tag does not stay in the bridge.
 *
 * \details The HW model of RegMem keeps CCB_REFTAGR0 zero.
 *
 * \par Expected results
 * - The sequence ends after the preparation stage with \ref CCB_RESULT_OPERATION_ERROR, the later stages
 *   are not executed, the bridge is reset, the callback is called.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Task_BlobUse_TagNotKept_EndsWithError( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    ccb_BlobUseRequest_t request = UtCcb_Get_UseRequest();

    UtCcb_Init_Default();

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobUse( &request ) );

    TEST_ASSERT_EQUAL( REGMEM_REQUEST_OK, RegMem_Set_ModelActive( UtCcb_HwModel_RefTagNotKept ) );

    Ccb_Task();
    Ccb_Task();

    TEST_ASSERT_EQUAL_UINT32( 1u, utCcb_StageCnt );
    TEST_ASSERT_EQUAL_UINT32( 1u, utCcb_CallbackCnt );
    TEST_ASSERT_EQUAL( CCB_RESULT_OPERATION_ERROR, utCcb_CallbackResult );
#endif
}

/* ============================ STAGE FAILURES ============================== */

/**
 * \brief   A failure reported by the stage executor ends the sequence with that result.
 *
 * \details The stub fails at the payload stage with the RNG error, the usage ends the same way at the
 *          execute stage with the invalid blob result.
 *
 * \par Expected results
 * - The sequence stops at the failing stage (three calls, five calls), the callback gets the result of the
 *   stub, the bridge is reset (CCB_CR zero), the state is idle, the stages after the failure are not executed.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Task_StageFailure_EndsWithStageResult( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    ccb_State_t             state      = CCB_STATE_BUSY;
    ccb_BlobCreateRequest_t createReq  = UtCcb_Get_CreateRequest();
    ccb_BlobUseRequest_t    useReq     = UtCcb_Get_UseRequest();

    UtCcb_Init_Default();

    utCcb_FailStage  = CCB_STAGE_PAYLOAD;
    utCcb_FailResult = CCB_RESULT_RNG_ERROR;

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobCreate( &createReq ) );
    UtCcb_Run_Task( UT_CCB_STAGE_CNT_CREATE );

    TEST_ASSERT_EQUAL_UINT32( UT_CCB_STAGE_CNT_AT_PAYLOAD, utCcb_StageCnt );
    TEST_ASSERT_EQUAL_UINT32( 1u, utCcb_CallbackCnt );
    TEST_ASSERT_EQUAL( CCB_RESULT_RNG_ERROR, utCcb_CallbackResult );
    TEST_ASSERT_EQUAL_UINT32( 0u, CCB->CR );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_IDLE, state );

    utCcb_StageCnt   = 0u;
    utCcb_FailStage  = CCB_STAGE_EXECUTE;
    utCcb_FailResult = CCB_RESULT_BLOB_INVALID;

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobUse( &useReq ) );
    UtCcb_Run_Task( UT_CCB_STAGE_CNT_USE );

    TEST_ASSERT_EQUAL_UINT32( UT_CCB_STAGE_CNT_USE, utCcb_StageCnt );
    TEST_ASSERT_EQUAL_UINT32( UT_CCB_CALLBACK_SECOND, utCcb_CallbackCnt );
    TEST_ASSERT_EQUAL( CCB_RESULT_BLOB_INVALID, utCcb_CallbackResult );
#endif
}


/**
 * \brief   The error code and the tamper events of the bridge end the sequence with the mapped result.
 *
 * \details The status register is preset before the first stage: trivial random IV (code 0x09), the tag
 *          mismatch (0x0C), another code (0x1F), a tamper event together with an error code.
 *
 * \par Expected results
 * - \ref CCB_RESULT_RNG_ERROR, \ref CCB_RESULT_BLOB_INVALID, \ref CCB_RESULT_OPERATION_ERROR and
 *   \ref CCB_RESULT_TAMPER (a tamper event wins over the error code). The sequence ends after the first stage,
 *   the callback is called, the module is idle again.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Task_BridgeStatus_MapsToResult( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    static const uint32_t        srValues[] =
    {
        ( UT_CCB_OPERR_IV_TRIVIAL << CCB_SR_OPERR_Pos ),
        ( UT_CCB_OPERR_TAG_MISMATCH << CCB_SR_OPERR_Pos ),
        ( UT_CCB_OPERR_OTHER << CCB_SR_OPERR_Pos ),
        ( CCB_SR_TAMP_EVT3 | ( UT_CCB_OPERR_OTHER << CCB_SR_OPERR_Pos ) ),
    };
    static const ccb_Result_t    results[] =
    {
        CCB_RESULT_RNG_ERROR,
        CCB_RESULT_BLOB_INVALID,
        CCB_RESULT_OPERATION_ERROR,
        CCB_RESULT_TAMPER,
    };
    ccb_BlobCreateRequest_t request = UtCcb_Get_CreateRequest();

    UtCcb_Init_Default();

    for( uint32_t idx = 0u; ( sizeof( srValues ) / sizeof( srValues[ 0u ] ) ) > idx; idx++ )
    {
        CCB->SR = 0u;
        TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobCreate( &request ) );

        CCB->SR        = srValues[ idx ];
        utCcb_StageCnt = 0u;
        Ccb_Task();

        TEST_ASSERT_EQUAL_UINT32( 1u, utCcb_StageCnt );
        TEST_ASSERT_EQUAL_UINT32( ( idx + 1u ), utCcb_CallbackCnt );
        TEST_ASSERT_EQUAL( results[ idx ], utCcb_CallbackResult );
    }
#endif
}

/* ================================= ABORT ================================== */

/**
 * \brief   Ccb_Set_Abort() aborts the running sequence.
 *
 * \details A creation was started, one stage was executed.
 *
 * \par Expected results
 * - \ref CCB_REQUEST_OK, CCB_CR is zero (reset), the state is idle, the result none, no callback, no further stage.
 * - A second abort (no sequence runs) and the abort of a module which is not initialized return \ref CCB_REQUEST_ERROR.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Set_Abort_RunningSequence_ResetsBridge( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    ccb_State_t             state   = CCB_STATE_BUSY;
    ccb_Result_t            result  = CCB_RESULT_OK;
    ccb_BlobCreateRequest_t request = UtCcb_Get_CreateRequest();

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_Abort() );

    UtCcb_Init_Default();

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobCreate( &request ) );
    Ccb_Task();

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_Abort() );
    TEST_ASSERT_EQUAL_UINT32( 0u, CCB->CR );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_State( &state ) );
    TEST_ASSERT_EQUAL( CCB_STATE_IDLE, state );
    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Get_Result( &result ) );
    TEST_ASSERT_EQUAL( CCB_RESULT_NONE, result );

    Ccb_Task();

    TEST_ASSERT_EQUAL_UINT32( 1u, utCcb_StageCnt );
    TEST_ASSERT_EQUAL_UINT32( 0u, utCcb_CallbackCnt );
    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_Abort() );
#endif
}


/**
 * \brief   Ccb_Set_Reset() is refused while a sequence runs (secure state build).
 *
 * \par Expected results
 * - \ref CCB_REQUEST_ERROR, the control register keeps the operation, the sequence continues.
 * - Ignored in the nonsecure state build.
 */
void Ut_Ccb_Set_Reset_SequenceRunning_ReturnsError( void )
{
#if !defined(UT_CCB_SECURE_BUILD)
    TEST_IGNORE_MESSAGE( "Not the secure state build on a line with the CCB" );
#else
    ccb_BlobCreateRequest_t request = UtCcb_Get_CreateRequest();

    UtCcb_Init_Default();

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Set_BlobCreate( &request ) );

    TEST_ASSERT_EQUAL( CCB_REQUEST_ERROR, Ccb_Set_Reset() );
    TEST_ASSERT_EQUAL_UINT32( UT_CCB_CCOP_ECDSA_CREATE_RNG, CCB->CR );
#endif
}

/* ============================== LOCAL HELPERS ============================= */

#if defined(CCB)

/** Returns the configuration of the tests: polling, the callback and the stage executor of the secure build */
static ccb_Config_t UtCcb_Get_Config( void )
{
    ccb_Config_t config;

    config.XferMode         = CCB_XFER_MODE_POLL;
    config.CompleteCallback = UtCcb_CompleteCallback;
    config.ChainStage       = UtCcb_ChainStage;

    return ( config );
}


/** Returns a curve whose pointers point to the operand buffer */
static pka_Curve_t UtCcb_Get_Curve( pka_DataCnt_t sizeBytes )
{
    pka_Curve_t curve;

    curve.Modulus   = utCcb_Operand;
    curve.A         = utCcb_Operand;
    curve.ASign     = PKA_SIGN_POSITIVE;
    curve.B         = utCcb_Operand;
    curve.Gx        = utCcb_Operand;
    curve.Gy        = utCcb_Operand;
    curve.Order     = utCcb_Operand;
    curve.SizeBytes = sizeBytes;

    return ( curve );
}


/** Expects the checks of the chain which the initialization makes and sets the returned states */
static void UtCcb_Expect_Chain( pka_State_t pkaState, sAes_State_t sAesState, rng_FunctionState_t rngState )
{
    utCcb_PkaState  = pkaState;
    utCcb_SAesState = sAesState;
    utCcb_RngState  = rngState;

    Pka_Get_State_ExpectAnyArgsAndReturn( PKA_REQUEST_OK );
    Pka_Get_State_ReturnThruPtr_pkaState( &utCcb_PkaState );
    SAes_Get_State_ExpectAnyArgsAndReturn( SAES_REQUEST_OK );
    SAes_Get_State_ReturnThruPtr_sAesState( &utCcb_SAesState );
    Rng_Get_ExecState_ExpectAnyArgsAndReturn( RNG_REQUEST_OK );
    Rng_Get_ExecState_ReturnThruPtr_state( &utCcb_RngState );
}


/** Expects the calls of a successful initialization */
static void UtCcb_Expect_Init( void )
{
    UtCcb_Expect_Chain( PKA_STATE_IDLE, SAES_STATE_IDLE, RNG_FUNCTION_ACTIVE );
    Rcc_Set_PeriphActive_ExpectAndReturn( RCC_PERIPH_CCB, RCC_REQUEST_OK );
}


/** Initializes the module with the configuration of the tests */
static void UtCcb_Init_Default( void )
{
    const ccb_Config_t config = UtCcb_Get_Config();

    UtCcb_Expect_Init();

    TEST_ASSERT_EQUAL( CCB_REQUEST_OK, Ccb_Init( &config ) );
}


/** Stage executor of the tests: records the stage and the value of CCB_REFTAGR0, fails at the chosen stage */
static ccb_Result_t UtCcb_ChainStage( ccb_Stage_t stage,
                                      const ccb_BlobCreateRequest_t * const createRequest,
                                      const ccb_BlobUseRequest_t * const useRequest )
{
    ccb_Result_t result = CCB_RESULT_OK;

    if( UT_CCB_STAGE_LOG_SIZE > utCcb_StageCnt )
    {
        utCcb_StageLog[ utCcb_StageCnt ]  = stage;
        utCcb_RefTagLog[ utCcb_StageCnt ] = CCB->REFTAGR[ 0u ];
    }
    else
    {
        /* Log is full */
    }

    utCcb_StageCnt++;
    utCcb_LastCreate = createRequest;
    utCcb_LastUse    = useRequest;

    if( utCcb_FailStage == stage )
    {
        result = utCcb_FailResult;
    }
    else
    {
        result = CCB_RESULT_OK;
    }

    return ( result );
}


/** Completion callback of the tests */
static void UtCcb_CompleteCallback( ccb_Result_t result )
{
    utCcb_CallbackCnt++;
    utCcb_CallbackResult = result;
}


/** Valid blob creation request: P-256 ECDSA, generated key */
static ccb_BlobCreateRequest_t UtCcb_Get_CreateRequest( void )
{
    static pka_Curve_t curve;
    ccb_BlobCreateRequest_t request;

    curve = UtCcb_Get_Curve( UT_CCB_SIZE_P256 );

    utCcb_Point.X = utCcb_CoordX;
    utCcb_Point.Y = utCcb_CoordY;

    request.Operation     = CCB_OP_ECDSA_SIGN;
    request.Curve         = &curve;
    request.Source        = CCB_KEY_GENERATE;
    request.ImportKey     = CCB_NULL_PTR;
    request.ImportKeySize = 0u;
    request.Blob          = utCcb_Blob;
    request.BlobSize      = UT_CCB_BLOB_SIZE_P256;
    request.PublicKey     = &utCcb_Point;

    return ( request );
}


/** Valid blob usage request: P-256 ECDSA signature, the tag of the blob is 0x00 ... 0x0F */
static ccb_BlobUseRequest_t UtCcb_Get_UseRequest( void )
{
    static pka_Curve_t curve;
    ccb_BlobUseRequest_t request;

    curve = UtCcb_Get_Curve( UT_CCB_SIZE_P256 );

    for( uint32_t idx = 0u; CCB_BLOB_TAG_BYTES > idx; idx++ )
    {
        utCcb_Blob[ UT_CCB_TAG_OFFSET_P256 + idx ] = (ccb_Data_t)idx;
    }

    utCcb_Point.X       = utCcb_CoordX;
    utCcb_Point.Y       = utCcb_CoordY;
    utCcb_Signature.R   = utCcb_CoordX;
    utCcb_Signature.S   = utCcb_CoordY;

    request.Operation   = CCB_OP_ECDSA_SIGN;
    request.Curve       = &curve;
    request.Blob        = utCcb_Blob;
    request.BlobSize    = UT_CCB_BLOB_SIZE_P256;
    request.Digest      = utCcb_Digest;
    request.DigestSize  = UT_CCB_DIGEST_SIZE;
    request.PeerPoint   = CCB_NULL_PTR;
    request.Message     = CCB_NULL_PTR;
    request.Signature   = &utCcb_Signature;
    request.ResultPoint = CCB_NULL_PTR;
    request.Result      = CCB_NULL_PTR;

    return ( request );
}


/** Calls the task the given number of times */
static void UtCcb_Run_Task( uint32_t taskCnt )
{
    for( uint32_t idx = 0u; taskCnt > idx; idx++ )
    {
        Ccb_Task();
    }
}

#endif /* CCB */

#if defined(UT_CCB_SECURE_BUILD)

/** HW model: the operation field of CCB_CR stays zero (the bridge ignores the written operation) */
static void UtCcb_HwModel_CcopNotKept( void )
{
    (void)__atomic_and_fetch( &CCB->CR, (uint32_t)~CCB_CR_CCOP, __ATOMIC_SEQ_CST );
}


/** HW model: CCB_REFTAGR0 stays zero */
static void UtCcb_HwModel_RefTagNotKept( void )
{
    (void)__atomic_and_fetch( &CCB->REFTAGR[ 0u ], 0u, __ATOMIC_SEQ_CST );
}

#endif /* UT_CCB_SECURE_BUILD */
