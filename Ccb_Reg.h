/**
 * \author Mr.Nobody
 * \file Ccb_Reg.h
 * \ingroup Ccb
 * \brief Ccb module Reg component header file.
 *
 * This component contains functionality for register operations. It is private
 * to the module (the register access is not shared with other modules).
 *
 */

#ifndef CCB_CCB_REG_H
#define CCB_CCB_REG_H

#ifdef __cplusplus
extern "C" {
#endif

/* ============================= INCLUDES =================================== */
#include "Ccb.h"                            /* Coupling and chaining operation */
#include "Ccb_Types.h"                      /* Module types definition        */
/* ============================= TYPEDEFS =================================== */

/** \brief List of CCB registers */
typedef enum
{
    CCB_REG_CR = 0u, /**< CCB control register             */
    CCB_REG_SR      , /**< CCB status register              */
    CCB_REG_REFTAGR0, /**< CCB reference tag register 0     */
    CCB_REG_REFTAGR1, /**< CCB reference tag register 1     */
    CCB_REG_REFTAGR2, /**< CCB reference tag register 2     */
    CCB_REG_REFTAGR3, /**< CCB reference tag register 3     */
    CCB_REG_CNT       /**< Count of available CCB registers */
}   ccb_RegId_t;


/** \brief Status of the bridge (CCB_SR) */
typedef struct
{
    uint32_t         OpStep;  /**< Current step of the operation (OPSTEP)    */
    uint32_t         OpError; /**< Operation error code (OPERR), 0 = no error */
    ccb_FlagState_t  Busy;    /**< Bridge busy (CCB_BUSY)                     */
    ccb_TamperMask_t Tamper;  /**< Tamper events (\ref ccb_Tamper_t mask)     */
}   ccb_Status_t;

/* ========================= SYMBOLIC CONSTANTS ============================= */

/* ========================= EXPORTED MACROS ================================ */

/* ========================= EXPORTED VARIABLES ============================= */

/* ======================== EXPORTED FUNCTIONS ============================== */

/* ---------------------------- Generic accessors --------------------------- */

void                        Ccb_Write_RegVal            ( ccb_RegId_t regId, uint32_t regValue );
uint32_t                    Ccb_Get_RegVal              ( ccb_RegId_t regId, uint32_t regMask );

/* ----------------------------- Register protocol -------------------------- */

ccb_RequestState_t          Ccb_Reg_Set_Operation       ( ccb_Ccop_t ccop );
ccb_RequestState_t          Ccb_Reg_Set_Reset           ( void );
ccb_RequestState_t          Ccb_Reg_Set_RefTag          ( const ccb_Data_t * const tag );
ccb_Status_t                Ccb_Reg_Get_Status          ( void );

#ifdef __cplusplus
}
#endif

#endif /* CCB_CCB_REG_H */
