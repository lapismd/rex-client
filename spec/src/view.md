# Session view

`session.view` and `session.attach` return a session's windows, layers, split
trees, and blocks with a revision. The client decodes it leniently so that newer
servers keep working.

## Requirements

| ID           | Requirement                                                                                                                                                                                          |
| ------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| RXC-VIEW-001 | The decoder MUST produce windows in server order, each with its layers from back to front, a binary split tree per layer, and the blocks of each layer with label, creator, flavor, host, and owner. |
| RXC-VIEW-002 | Unknown fields MUST be ignored. An unknown layer kind MUST decode as floating, an unknown layer state as normal, and an unknown split direction as horizontal. Null arrays MUST decode as empty.     |
| RXC-VIEW-003 | Windows, layers, and blocks with a null ID MUST be dropped rather than failing the whole view. A layout node with neither a block nor a split MUST fail decoding.                                    |
| RXC-VIEW-004 | Views MUST be comparable by revision so that callers keep the newest view and ignore `session_view_changed` events whose revision is at or below the one they hold.                                  |
