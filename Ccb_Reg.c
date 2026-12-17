/**
 * \author Mr.Nobody
 * \file Ccb_Reg.c
 * \ingroup Ccb
 * \brief Ccb module Reg component functionality.
 *
 * Register access of the module: generic accessors (bounds checked register ID) and the register
 * protocols of the coupling and chaining bridge. The registers are written only here, the masks
 * come from the CMSIS device header.
 *
 * Properties of the registers, which the protocols respect (RM0517 - CCB chapter):
 * - CCB_CR.CCOP is ignored while CCB_SR.CCB_BUSY is set, and a value which is not listed in the
 *   reference manual is ignored, so the written value is verified by read-back.
 * - CCB_CR.IPRST starts or aborts a sequence and clears the data in the SAES and in the PKA. It is
 *   cleared only after CCB_SR.CCB_BUSY and CCB_SR.OPSTEP are cleared (otherwise the clear is ignored).
 *   IPRST must be low while any other CCB register is written. After the clear all registers read
 *   with their reset value (CCOP = 0, OPERR = 0, tamper flags cleared).
 * - CCB_SR is read-only. The bridge sets IPRST by itself when OPERR is not zero or a tamper flag is set.
 * - The reference tag CCB_REFTAGRx is written word by word, the 32-bit access is the only write access
 *   of the bridge.
 *
 */
/* ============================== INCLUDES ================================== */
#include "Ccb_Reg.h"                        /* Self include                   */
#include "Ccb_Types.h"                      /* Module types definitions       */
#include "Stm32.h"                          /* CCB registers definition       */

#if defined(CCB)
/* ============================== TYPEDEFS ================================== */

/** \brief Structure type used to store physical address of CCB registers.
 * This array is used to reduce size of configuration array. With this style
 * the registers are referenced through enumeration.
 *
 */
typedef struct
{
    ccb_RegId_t         RegId;   /**< Peripheral register ID      */
    volatile uint32_t * RegAddr; /**< Peripheral register address */
}   ccb_RegList_t;

/* ========================== SYMBOLIC CONSTANTS ============================ */

/** \brief Count of read iterations of the status while the bridge finishes a reset */
#define CCB_REG_TIMEOUT_RAW             ( 0x10000u )

/** \brief Count of 32-bit words of the reference tag */
#define CCB_REG_TAG_WORD_CNT            ( CCB_BLOB_TAG_BYTES / CCB_REG_BYTES_PER_WORD )

/** \brief Mask of all bits of a register */
#define CCB_REG_FULL_MASK               ( 0xFFFFFFFFu )

/** \brief Count of bytes of a 32-bit word */
#define CCB_REG_BYTES_PER_WORD          ( 4u )

/** \brief Count of bits of a byte */
#define CCB_REG_BITS_PER_BYTE           ( 8u )

/** \brief Mask of the tamper flags in CCB_SR (TAMP_EVT0 to TAMP_EVT5) */
#define CCB_REG_SR_TAMPER_MASK          ( CCB_SR_TAMP_EVT0 | CCB_SR_TAMP_EVT1 | CCB_SR_TAMP_EVT2 | \
                                          CCB_SR_TAMP_EVT3 | CCB_SR_TAMP_EVT4 | CCB_SR_TAMP_EVT5 )

/* =============================== MACROS =================================== */

/** Address of a reference tag register in the CMSIS structure from the register ID */
#define CCB_REG_TAG_ADDR( REG_ID )      ( &( CCB->REFTAGR[ ( REG_ID ) - CCB_REG_REFTAGR0 ] ) )

/* =========================== LOCAL VARIABLES ============================== */

/** \brief CCB registers configuration structure
 *
 * This structure is used to store addresses of CCB registers.
 * It is used to reduce code size while referring to CCB registers.
 */
static const ccb_RegList_t              ccb_RegList[] =
{
    { .RegId = CCB_REG_CR      , .RegAddr = &(CCB->CR          ) }, /**< CCB control register           */
    { .RegId = CCB_REG_SR      , .RegAddr = &(CCB->SR          ) }, /**< CCB status register            */
    { .RegId = CCB_REG_REFTAGR0, .RegAddr = CCB_REG_TAG_ADDR( CCB_REG_REFTAGR0 ) }, /**< CCB reference tag register 0 */
    { .RegId = CCB_REG_REFTAGR1, .RegAddr = CCB_REG_TAG_ADDR( CCB_REG_REFTAGR1 ) }, /**< CCB reference tag register 1 */
    { .RegId = CCB_REG_REFTAGR2, .RegAddr = CCB_REG_TAG_ADDR( CCB_REG_REFTAGR2 ) }, /**< CCB reference tag register 2 */
    { .RegId = CCB_REG_REFTAGR3, .RegAddr = CCB_REG_TAG_ADDR( CCB_REG_REFTAGR3 ) }, /**< CCB reference tag register 3 */
};

_Static_assert( (sizeof(ccb_RegList) / sizeof(ccb_RegList_t)) == CCB_REG_CNT,
                "Ccb_Reg: ccb_RegList has incorrect size." );

_Static_assert( CCB_REG_TAG_WORD_CNT == ( CCB_REG_CNT - CCB_REG_REFTAGR0 ),
                "Ccb_Reg: the reference tag does not match the reference tag registers." );

/* ======================== FORWARD DECLARATIONS ============================ */

static ccb_RequestState_t   Ccb_Reg_Wait_Idle       ( void );

/* ========================= EXPORTED FUNCTIONS ============================= */

/**
 * \brief Writes the whole register (no read-modify-write).
 *
 * \param regId    [in]: CCB register ID
 * \param regValue [in]: Value to write to the register, invalid register ID is ignored
 */
void Ccb_Write_RegVal( ccb_RegId_t regId, uint32_t regValue )
{
    if( CCB_REG_CNT > regId )
    {
        *ccb_RegList[regId].RegAddr = regValue;
    }
    else
    {
        /* Invalid register ID, no action required */
    }
}


/**
 * \brief Gets the register value with given mask.
 *
 * \param regId   [in]: CCB register ID
 * \param regMask [in]: Mask to apply to the register
 * \return Register value with applied mask, 0 for invalid register ID
 */
uint32_t Ccb_Get_RegVal( ccb_RegId_t regId, uint32_t regMask )
{
    uint32_t retValue = 0u;

    if( CCB_REG_CNT > regId )
    {
        retValue = ( *ccb_RegList[regId].RegAddr & regMask );
    }
    else
    {
        /* Invalid register ID, zero is returned */
        retValue = 0u;
    }

    return ( retValue );
}


/**
 * \brief Selects the coupling and chaining operation (CCB_CR.CCOP).
 *
 * The operation is written only when the bridge is idle and not in the reset (CCB_BUSY and IPRST
 * are clear), the written value is verified by read-back (the bridge ignores a value which it does
 * not know).
 *
 * \param ccop [in]: Coupling and chaining operation
 * \return \ref CCB_REQUEST_OK when the operation is selected, otherwise \ref CCB_REQUEST_ERROR
 */
ccb_RequestState_t Ccb_Reg_Set_Operation( ccb_Ccop_t ccop )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;
    const uint32_t     busyBits = Ccb_Get_RegVal( CCB_REG_SR, CCB_SR_BUSY );
    const uint32_t     resetBit = Ccb_Get_RegVal( CCB_REG_CR, CCB_CR_IPRST );

    if( ( 0u == busyBits ) &&
        ( 0u == resetBit )    )
    {
        Ccb_Write_RegVal( CCB_REG_CR, (uint32_t)ccop );

        const uint32_t readBack = Ccb_Get_RegVal( CCB_REG_CR, ( CCB_CR_CCOP | CCB_CR_IPRST ) );

        if( (uint32_t)ccop == readBack )
        {
            retState = CCB_REQUEST_OK;
        }
        else
        {
            /* The bridge did not accept the operation */
            retState = CCB_REQUEST_ERROR;
        }
    }
    else
    {
        /* Bridge is busy or in the reset, the write would be ignored */
        retState = CCB_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Resets the bridge (CCB_CR.IPRST), which aborts a running sequence and clears the SAES and the PKA.
 *
 * IPRST is set, the bridge is waited for (bounded) until CCB_BUSY and OPSTEP are clear and IPRST is
 * cleared. The clear is verified by read-back.
 *
 * \return \ref CCB_REQUEST_OK when the bridge is idle with the reset values, otherwise
 *         \ref CCB_REQUEST_ERROR (IPRST stays set)
 */
ccb_RequestState_t Ccb_Reg_Set_Reset( void )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

    Ccb_Write_RegVal( CCB_REG_CR, CCB_CR_IPRST );

    retState = Ccb_Reg_Wait_Idle();

    if( CCB_REQUEST_OK == retState )
    {
        Ccb_Write_RegVal( CCB_REG_CR, 0u );

        const uint32_t readBack = Ccb_Get_RegVal( CCB_REG_CR, ( CCB_CR_IPRST | CCB_CR_CCOP ) );

        if( 0u == readBack )
        {
            retState = CCB_REQUEST_OK;
        }
        else
        {
            /* The reset bit did not clear */
            retState = CCB_REQUEST_ERROR;
        }
    }
    else
    {
        /* The bridge did not finish the reset */
        retState = CCB_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Writes the reference tag of a blob (CCB_REFTAGR0 to CCB_REFTAGR3).
 *
 * Every register takes four bytes of the tag as a little-endian word (the first byte is the least
 * significant one), the first register takes the first four bytes.
 *
 * \param tag [in]: Reference tag, \ref CCB_BLOB_TAG_BYTES bytes, must not be CCB_NULL_PTR
 * \return \ref CCB_REQUEST_OK when all registers read back as written, otherwise \ref CCB_REQUEST_ERROR
 */
ccb_RequestState_t Ccb_Reg_Set_RefTag( const ccb_Data_t * const tag )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

    if( CCB_NULL_PTR != tag )
    {
        retState = CCB_REQUEST_OK;

        for( uint32_t wordIdx = 0u; CCB_REG_TAG_WORD_CNT > wordIdx; wordIdx++ )
        {
            const ccb_RegId_t regId     = (ccb_RegId_t)( (uint32_t)CCB_REG_REFTAGR0 + wordIdx );
            uint32_t          wordValue = 0u;

            for( uint32_t byteIdx = 0u; CCB_REG_BYTES_PER_WORD > byteIdx; byteIdx++ )
            {
                const uint32_t tagByte = tag[( wordIdx * CCB_REG_BYTES_PER_WORD ) + byteIdx];

                wordValue |= ( tagByte << ( byteIdx * CCB_REG_BITS_PER_BYTE ) );
            }

            Ccb_Write_RegVal( regId, wordValue );

            const uint32_t readBack = Ccb_Get_RegVal( regId, CCB_REG_FULL_MASK );

            if( wordValue != readBack )
            {
                retState = CCB_REQUEST_ERROR;
            }
            else
            {
                /* Register holds the written word */
            }
        }
    }
    else
    {
        /* No tag given, nothing is written */
        retState = CCB_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Reads the status of the bridge (CCB_SR).
 *
 * \return Status: step, error code, busy flag and the tamper events
 */
ccb_Status_t Ccb_Reg_Get_Status( void )
{
    ccb_Status_t status;
    const uint32_t srValue = Ccb_Get_RegVal( CCB_REG_SR, CCB_REG_FULL_MASK );

    status.OpStep  = ( ( srValue & CCB_SR_OPSTEP ) >> CCB_SR_OPSTEP_Pos );
    status.OpError = ( ( srValue & CCB_SR_OPERR ) >> CCB_SR_OPERR_Pos );
    status.Tamper  = ( ( srValue & CCB_REG_SR_TAMPER_MASK ) >> CCB_SR_TAMP_EVT0_Pos );

    if( 0u != ( srValue & CCB_SR_BUSY ) )
    {
        status.Busy = CCB_FLAG_SET;
    }
    else
    {
        status.Busy = CCB_FLAG_RESET;
    }

    return ( status );
}

/* ========================== LOCAL FUNCTIONS =============================== */

/**
 * \brief Waits until the bridge is idle (CCB_BUSY and OPSTEP are clear), bounded.
 *
 * \return \ref CCB_REQUEST_OK when the bridge became idle, \ref CCB_REQUEST_ERROR on the timeout
 */
static ccb_RequestState_t Ccb_Reg_Wait_Idle( void )
{
    ccb_RequestState_t retState = CCB_REQUEST_ERROR;

    for( uint32_t idx = 0u; CCB_REG_TIMEOUT_RAW > idx; idx++ )
    {
        const uint32_t srBits = Ccb_Get_RegVal( CCB_REG_SR, ( CCB_SR_BUSY | CCB_SR_OPSTEP ) );

        if( 0u == srBits )
        {
            retState = CCB_REQUEST_OK;
            break;
        }
        else
        {
            /* The bridge is still busy */
            retState = CCB_REQUEST_ERROR;
        }
    }

    return ( retState );
}

#endif /* CCB */
