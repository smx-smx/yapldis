## yapldis
ADB Broadband YAPL disassembler and decompiler (C# / .NET 8).

### Build & usage
Requires the .NET 8 SDK (zero external NuGet dependencies):

```bash
dotnet build -c Release
```

```bash
# Disassemble a YAPL module or TPL page (optionally a single function)
dotnet run -- <file.yapl|page.html> [function]
dotnet run -- disasm <file|dir> [function]

# Decompile a YAPL module or TPL page to structured source
dotnet run -- decompile <file.yapl|page.html> [function]

# Reconstruct TPL pages as HTML interleaved with <?yapl ... ?> blocks
dotnet run -- decompile <page.html> --tpl-html

# Annotate str:get() calls with localized text from *.yapls files
dotnet run -- decompile <file.yapl> --nls <www/nls/default>

# Batch-verify all YAPL/TPL binaries under a directory
dotnet run -- disasm <www_dir>
dotnet run -- decompile <www_dir>
```

### What are yapl files?
YAPL files are files used by the `httpd` binary shipped with ADB modem/routers.

They use a custom programming language (Yet Another Programming Language?) that compiles to binary.

The binary format uses a proprietary VM, which has been reverse engineered in order to write this disassembler and decompiler.

### Binary format
All multi-byte header integers and bytecode operands are big-endian unsigned integers.

- **Header (16 bytes):**
  - `magic` (`char[4]`): `"Yapl"` (`0x5961706c`)
  - `type` (`uint32`): `0` = TPL/page (HTML mixed with YAPL, requires `num_functions == 0`), `1` = YAPL module
  - `num_strings` (`uint32`): number of null-terminated strings in the string pool
  - `num_functions` (`uint32`): number of entries in the function table
- **String pool:** `num_strings` consecutive NUL-terminated C strings.
- **Function table:** `num_functions` entries, each consisting of a NUL-terminated function name followed by a `uint32` byte offset relative to the start of the code section.
- **Code section:** bytecode stream extending to EOF.
- **Localization files (`.yapls`):** plain-text `key=value` files under `nls/<lang>/` queried by `str:get` (not YAPL bytecode).

### VM architecture
The virtual machine executes variable-length instructions starting with an 8-bit opcode byte:
- Low 6 bits (`insn & 0x3F`): opcode (`0..47`; opcode `48` is the compiler-only `LABEL` pseudo-op and is outside the VM dispatch table).
- High 2 bits (`(insn >> 6) & 3`): operand byte size (`0 -> 0`, `1 -> 1`, `2 -> 2`, `3 -> 4` bytes).

Operands are zero-extended big-endian unsigned 32-bit integers (negative integer literals are compiled as `LDCI #0; LDCI #N; SUB`). The VM validates operands according to 5 operand classes:
- `0`: no operand
- `1`: integer immediate or 0-based function argument index (`LDCI`, `LDA`, `ADA`)
- `2`: string pool index (`< num_strings`: `LDCS`, `LDG`, `ADG`, `CALL`)
- `3`: local variable index (`<= 4095`, dynamically grown from 32 slots: `LDL`, `ADL`, `LDN`, `INCL`)
- `4`: absolute byte offset from the start of the code section (`< code_size`: `J`, `BZ`, `BNE`)

#### Stack, values, and notable semantics
- **Value types:** `0` = undef, `1` = base-pointer frame marker (`MBP`), `2` = 32-bit signed integer, `3` = string, `4` = local/arg variable reference (`ADL`/`ADA`), `5` = array/map/global node (`ADG`/`AAE`/`AME`).
- **Truthiness (`BZ`, `LAND`, `LOR`, `LNOT`):** falsy values are `0`, `""`, and `"0"` (as well as undef/BP).
- **Arrays and maps:** Both share a single linked-list node structure; `AAE`/`AAEW` index by 0-based integer position and `AME`/`AMEW` index by string key.
- **Overloaded string operators:**
  - `ADD`: integer addition if both operands parse as base-10 integers; otherwise string concatenation.
  - `SUB`: integer subtraction if both operands parse as base-10 integers; otherwise removes the first occurrence of substring `b` from `a`.
  - `INCL`: increments a numeric local by `1`, or appends `'1'` to a non-numeric string.
  - `CGT`/`CGE` and `CLT`/`CLE`: numeric comparison if both parse as integers; otherwise substring containment (`strstr(a, b) != NULL` for `CGT`/`CGE`, `strstr(b, a) != NULL` for `CLT`/`CLE`).
- **Unimplemented bitwise opcodes:** `BAND`, `BOR`, and `BNOT` are no-ops in `httpd` (use `math:and`, `math:or`, `math:not` instead).
- **Magic pseudo-globals (`LDG`):** `_FILE`, `_FRAME`, and `_FUNCTION` are resolved dynamically before global table lookup.
- **Template frames (`HALT`):** Inside `tpl:source`/`tpl:read`/`tpl:cachesource`/`tpl:cacheread`, `HALT` returns from the template frame (pushing the captured output buffer for `*read`) instead of halting the whole VM.

#### Modules
The VM supports modules. Some are builtins, but user modules can be loaded from file

List of builtin modules and functions:
- array
	- len
	- tolist
	- sorted_set_list
	- sorted_list
	- keys
	- remove_key
	- sort
	- match
- cm
	- get
	- getv
	- geto
	- getmd
	- getmdt
	- getn
	- getd
	- a_set
	- set
	- a_setm
	- setm
	- save
	- savehard
	- stop
	- start
	- reset
	- reboot
	- add
	- adds
	- del
	- pathsave
	- dump
	- dumpdm
	- user
	- canadd
- hmac
	- sha256
	- store_nonce
	- delete_nonce
- http
	- error
	- redirect
	- redirect_abs
	- urlput
	- session_new
	- session_end
	- session_setlang
	- session_get
	- session_put
	- session_check
	- upload
	- get_upload_filename
	- ispage
	- istpl
	- setlanguage
	- getlanguage
	- flush
	- set_content_type
	- set_cache_control
	- set_header
	- build_url
	- check_auth_basic
- list
	- add
	- in
	- pos
	- insert
	- put
	- remove
	- array
	- get
	- first
	- last
	- len
- math
	- and
	- or
	- not
	- htoi
	- itoh
	- btoh
	- htob
	- hex_cut
	- pow
	- same_subnet
	- valid_ip_in_subnet
	- net_addr
	- ip_in_range
	- valid_ip
	- broadcast_addr
- net
	- ipv4norm
	- macnorm
	- subnetnorm
	- same_subnet
	- valid_ip_in_subnet
	- subnet_addr
	- broadcast_addr
	- ip_in_range
	- valid_ip
- str
	- array
	- cat
	- get
	- xmlescape
	- shellescape
	- jsescape
	- httpescape
	- len
	- trim
	- ltrim
	- replace
	- rtrim
	- truncate
	- split
	- tokens
	- toarray
	- print
	- tolower
	- toupper
	- objid
	- getvar
	- crypt
	- salt
	- isyapls
	- match
	- echo
	- ipv4norm
	- macnorm
	- subnetnorm
	- rand
	- isvar
- sys
	- exec
	- execprint
	- execreadln
	- execread
	- touch
	- write
	- read
	- readfull
	- cat
	- fork
	- link
	- unlink
	- isfile
	- isdir
	- islink
	- ls
	- readdir
	- openlog
	- log
	- mktemp
	- trace
	- random
	- sleep
	- exit
	- copy
	- mkdir
	- rmdir
	- mkfifo
	- move
	- installcallback
- time
	- iso8601toepoch
	- utctolocal
	- localtoutc
	- epoch
	- clock
	- strp
	- s2dhms
	- strf
- tpl
	- source
	- read
	- cachesource
	- cacheread
