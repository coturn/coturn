#ifndef OAUTH_TOKEN_INPUT_H
#define OAUTH_TOKEN_INPUT_H

#include "apputils.h"
#include "ns_turn_msg.h"

#include <stdlib.h>
#include <string.h>

static inline bool decode_token_input(const char *input, encoded_oauth_token *token) {
  size_t size;
  unsigned char *decoded = base64_decode(input, strlen(input), &size);
  if (!decoded || size > sizeof(token->token)) {
    free(decoded);
    return false;
  }
  memcpy(token->token, decoded, size);
  token->size = size;
  free(decoded);
  return true;
}

#endif
