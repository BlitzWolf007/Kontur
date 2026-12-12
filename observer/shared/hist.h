#pragma once

/*
 * Duration histogram layout shared by every observer histogram.
 *
 * 23 buckets, 1-2-5 steps: <1us <2us <5us <10us <20us <50us <100us <200us
 * <500us <1ms <2ms <5ms <10ms <20ms <50ms <100ms <200ms <500ms <1s <2s <5s
 * <10s, then everything above (overflow).
 *
 * The five assignment buckets are exact sums of ranges:
 *   <10us  = 0..3     <100us = 4..6     <1ms = 7..9
 *   <10ms  = 10..12   >=10ms = 13..22
 */

#define KONTUR_HIST_BUCKETS 23
