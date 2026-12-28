/* Glue between the Ziggurat staticlib (ziggurat.h) and the OpenThread RCP. */

#ifndef ZIGGURAT_GLUE_H_
#define ZIGGURAT_GLUE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Start the embedded stack on the RCP's otInstance, on the first PROP_ZIGGURAT
 * write. Idempotent after the first call. */
void ziggurat_glue_start(void);

bool ziggurat_glue_started(void);

/* Give the radio to the embedded stack, on every PROP_ZIGGURAT write. */
void ziggurat_glue_claim_radio(void);

/* Notice that a Spinel stack reset took the radio away from the embedded stack, which
 * then stays off it until the next claim. Must run before the host that sent the reset
 * enables the radio for itself, so this relies on the host to wait for the answer. */
void ziggurat_glue_check_radio(void);

/* Queue one unsolicited PROP_ZIGGURAT frame to the host. Implemented in
 * ziggurat_ncp.cpp (needs the NCP encoder). */
bool ziggurat_ncp_host_send(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* ZIGGURAT_GLUE_H_ */
