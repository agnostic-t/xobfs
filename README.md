# XOBFS

Tiny project (STB-like header-only, 0 dependencies) for data obfuscation. Projects aims to make lightweight stealth obfuscation protocol without any signatures. Obfuscated data seems to be random to 3-party viewer (e.g. DPI/IDS)

## Example

API is extremly simple, here goes example for obfuscating data:

```c
// Storage for output obfuscated data
uint8_t *obfuscated = NULL; 

// Length of the output on success
// -1 on failure
ssize_t len = xobfs_obfs(
    (uint8_t *)msg, sizeof(msg), // data: len of the data
    (uint8_t *)psk, strlen(psk), // key:  len of the key
    &obfuscated // where to store output
);

if (len < 0) {
    fprintf(stderr, "[main] failed to call xobfs_obfs\n");
    return -1;
}

... // do something with obfuscated data

// was allocated in xobfs_obfs
free(obfuscated);
```

Each call of `xobfs_obfs` will produce new result, with different size.

And de-obfuscation is basicly the same, just:
- change `msg` and `sizeof(msg)` to `obfs_data` and `obfs_len` (get it from network for example, from xobfs_obfs function)
- change `xobfs_obfs` to `xobfs_deobfs`
- keep PSK the same

### Test for repeating patterns and entropy

When developing such protocols will be very useful tool for detecting collisions between results. Here quick example on how to do that:

```sh
./scripts/build # build the test

./bin/xobfs_test > ./logs.txt

# Basic entropy
python ./entropy_test.py 
python ./repeating_test.py
```

If repeating_test script will show 0 substrings or about 5 substrings - that's good result, otherwise protocol is unsafe.

> NOTICE!
> `repeating_test` script can use about 14GB of RAM
> *Decrease number of iterations* or *length of the message* to reduce RAM usage

## Docs

Main API provides 2 functions:

- `xobfs_obfs`: Obfuscates incoming `data`, using given `psk`
  - `uint8_t *data`: Plain text/bytes, that needs to be obfuscated
  - `size_t data_len`: Length of incoming data
  - `uint8_t *psk`: Pre-shared key
  - `size_t psk_len`: Length of the key
  - `uint8_t **output`: Pointer to variable to store output

- `xobfs_deobfs`: De-obfuscates given `data` with `psk`. PSK needs to be the same as in `xobfs_obfs`
  - `uint8_t *obfs_data`: Obfuscated data 
  - `size_t obfs_len`: Length of incoming data
  - `uint8_t *psk`: Pre-shared key
  - `size_t psk_len`: Length of the key
  - `uint8_t **output`: Pointer to variable to store output

Both functions return `ssize_t`: -1 on failure, size of output on success.
