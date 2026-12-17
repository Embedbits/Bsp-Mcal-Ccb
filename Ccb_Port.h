/**
 * \author Mr.Nobody
 * \file Ccb_Port.h
 * \ingroup Ccb
 * \brief Ccb module public functionality
 *
 * This file contains all available public functionality, any other files shall
 * not used outside of the module.
 *
 */

#ifndef CCB_CCB_PORT_H
#define CCB_CCB_PORT_H

#ifdef __cplusplus
extern "C" {
#endif

/* ============================== INCLUDES ================================== */
#include "Ccb_Types.h"                      /* Module types definition        */
/* ============================== TYPEDEFS ================================== */

/* ========================== SYMBOLIC CONSTANTS ============================ */

/* ========================== EXPORTED MACROS =============================== */

/* ========================== EXPORTED VARIABLES ============================ */

/* ========================= EXPORTED FUNCTIONS ============================= */

ccb_ModuleVersion_t Ccb_Get_ModuleVersion  ( void );

ccb_RequestState_t  Ccb_Init               ( const ccb_Config_t * const ccbConfig );
ccb_RequestState_t  Ccb_Deinit             ( void );
void                Ccb_Task               ( void );
ccb_RequestState_t  Ccb_Get_DefaultConfig  ( ccb_Config_t * const ccbConfig );

/* ----------------------------- Capability ---------------------------------- */

ccb_RequestState_t  Ccb_Get_Capability     ( ccb_Operation_t operation, ccb_FunctionState_t * const supported );
ccb_RequestState_t  Ccb_Get_BlobSize       ( ccb_Operation_t operation,
                                             const pka_Curve_t * const curve,
                                             ccb_Size_t * const blobSize );

/* ----------------------------- Sequences ----------------------------------- */

ccb_RequestState_t  Ccb_Set_BlobCreate     ( const ccb_BlobCreateRequest_t * const request );
ccb_RequestState_t  Ccb_Set_BlobUse        ( const ccb_BlobUseRequest_t * const request );
ccb_RequestState_t  Ccb_Set_Abort          ( void );
ccb_RequestState_t  Ccb_Get_State          ( ccb_State_t * const ccbState );
ccb_RequestState_t  Ccb_Get_Result         ( ccb_Result_t * const result );

/* ------------------------- Status and recovery ----------------------------- */

ccb_RequestState_t  Ccb_Get_TamperFlags    ( ccb_TamperMask_t * const tamperFlags );
ccb_RequestState_t  Ccb_Set_Reset          ( void );

#ifdef __cplusplus
}
#endif

#endif /* CCB_CCB_PORT_H */
