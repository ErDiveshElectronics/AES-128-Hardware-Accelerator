# High-Efficiency AES-128 Decryption Engine
**Design and Implementation of a 5-Byte Header-Aligned Hardware Accelerator**

* **Prepared By:** Er. Divesh Pandey
* **Designation:** Project Engineer | Electronics Engineer
* **Field:** Digital Logic Design & Hardware Security

---

## 1. Project Objective
To design and implement a VHDL-based AES decryption system that automatically processes a 134-byte data stream. The system is engineered to:
* **Skip the first 5 bytes (Header):** Isolate the protocol metadata.
* **Decrypt exactly 128 bytes of ciphertext:** Process 8 full AES blocks sequentially.
* **Identify the final 1-byte (Footer):** Mark the end of the data stream.
* **Handle data misalignment:** Correct the 5-byte offset shift within 128-bit RAM words.

## 2. System Architecture

### A. AES128_Universal (Core Engine)
The core component implements the AES cryptographic primitives. To save hardware resources, it utilizes a sequential architecture:
* **Key Expansion:** Dynamically generates 11 round keys from the 128-bit input key in reverse order for decryption.
* **State Machine:** Processes SubBytes, ShiftRows, and MixColumns over multiple cycles to reduce combinatorial path delay and improve timing closure.
* **Column-by-Column MixColumns:** Processes 32 bits (one column) per cycle, making it resource-efficient for mid-range FPGAs.

### B. AES_Full_System (Controller & Aligner)
This is the "brain" of the project. Because the ciphertext starts at Byte 5, the data is not aligned with 128-bit RAM boundaries.
* **Sliding Window Logic:** Buffers 11 bytes from the current word and combines them with 5 bytes from the next word to form a perfect 16-byte block.
* **BRAM Interface:** Manages the 1-cycle latency of synchronous Block RAM using a specialized `wait_for_buffer` state.

## 3. Controller Logic: Line-by-Line Analysis

### Handling RAM Latency (The Wait State)
```vhdl
when FETCH_FIRST => 
    buffer_curr <= ram_data_rd; 
    ram_addr_rd <= x"01"; 
    state <= wait_for_buffer;

when wait_for_buffer => 
    state <= FETCH_NEXT;

Analysis: This is a "Synchronization Bridge". It provides the FPGA Block RAM exactly one clock cycle to update its output data bus, preventing the system from sampling "stale" data.
The "Sliding Window" Concatenation

aes_in <= buffer_curr(87 downto 0) & ram_data_rd(127 downto 88);

Analysis: This aligns the shifted data for the decryption engine. It extracts the trailing 88 bits (11 bytes) of the current word and appends the leading 40 bits (5 bytes) of the next word to bypass the header perfectly.


4. Simulation and Verification
The verification phase utilized a specialized VHDL Testbench designed to emulate a synchronous 128-bit wide RAM with a 1-cycle read latency.
Test Vector Profile (134-Byte Packet):

RAM Address               Data Content (Hexadecimal)               Description
source_ram(0)        122204550097DA789CE8F7ECC0837EA3          5B Header + 11B Ciphertext
source_ram(1-7)      ECB1FFF86937795D7864205AC1F06769...       Middle Blocks of Ciphertext
source_ram(8)        553C59FFD7FF0000000000000000000.          5B Ciphertext + 1B Footer + Padding 



Key Used: 0x534543524554... (ASCII for "SECRET")
Target Header: 0x1222045500
Result: The system successfully achieves 100% data integrity across the 134-byte packet, preserving the header and correctly injecting the 0xFF footer.
Developed for high-throughput hardware security applications.

