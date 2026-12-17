#======================== Unit tests configuration ============================#
# Unit tests of Ccb module. Registered in module CMakeLists.txt by
# UnitTesting_AddPath() and created by UnitTesting_Generate() in "UnitTest"
# build (see EmBi_Platform/CMake/UnitTesting/README.md).
#
# The same source is built twice: "Ccb" is the nonsecure state build, "CcbSecure"
# is the secure state build (__ARM_FEATURE_CMSE is 3 for the module and the tests).
# The STM32H503 has no TrustZone, its secure state build is not available.

get_filename_component(CCB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
get_filename_component(MCAL_DIR "${CCB_DIR}/.." ABSOLUTE)

UnitTesting_Add_Test(
    NAME            Ccb
    TEST_SOURCE     Test_Ccb.c
    UUT_SOURCES     ${CCB_DIR}/Ccb.c
                    ${CCB_DIR}/Ccb_Reg.c
    MOCK_HEADERS    ${MCAL_DIR}/Rcc/Rcc_Port.h
                    ${MCAL_DIR}/Pka/Pka_Port.h
                    ${MCAL_DIR}/SAes/SAes_Port.h
                    ${MCAL_DIR}/Rng/Rng_Port.h
    INCLUDE_DIRS    ${CCB_DIR}
                    ${MCAL_DIR}/Rcc
                    ${MCAL_DIR}/Pka
                    ${MCAL_DIR}/SAes
                    ${MCAL_DIR}/Rng
                    ${MCAL_DIR}/Gpdma
    LINK_LIBS       ut_RegMem                           # Registers in host memory
                    ut_CmsisHost                        # CMSIS core intrinsics on host
    FORCE_INCLUDES  ${UNIT_TESTING_CMSIS_HOST_HEADER}   # Replaces cmsis_gcc.h
    HOST_LIBS       Ral_Lib                             # ST LL compiled for host
    COVERAGE_EXCLUDE ".*/Ral/.*"
)

if(NOT TARGET_MCU MATCHES "^STM32H503")
    UnitTesting_Add_Test(
        NAME            CcbSecure
        TEST_SOURCE     Test_Ccb.c
        UUT_SOURCES     ${CCB_DIR}/Ccb.c
                        ${CCB_DIR}/Ccb_Reg.c
        MOCK_HEADERS    ${MCAL_DIR}/Rcc/Rcc_Port.h
                        ${MCAL_DIR}/Pka/Pka_Port.h
                        ${MCAL_DIR}/SAes/SAes_Port.h
                        ${MCAL_DIR}/Rng/Rng_Port.h
        INCLUDE_DIRS    ${CCB_DIR}
                        ${MCAL_DIR}/Rcc
                        ${MCAL_DIR}/Pka
                        ${MCAL_DIR}/SAes
                        ${MCAL_DIR}/Rng
                        ${MCAL_DIR}/Gpdma
        DEFINITIONS     __ARM_FEATURE_CMSE=3
        LINK_LIBS       ut_RegMem                           # Registers in host memory
                        ut_CmsisHost                        # CMSIS core intrinsics on host
        FORCE_INCLUDES  ${UNIT_TESTING_CMSIS_HOST_HEADER}   # Replaces cmsis_gcc.h
        HOST_LIBS       Ral_Lib                             # ST LL compiled for host
        COVERAGE_EXCLUDE ".*/Ral/.*"
    )
endif()
