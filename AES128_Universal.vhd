library IEEE;
use IEEE.STD_LOGIC_1164.ALL;
use IEEE.NUMERIC_STD.ALL;

entity AES128_Universal is
    port (
        clk      : in  std_logic;
        rst      : in  std_logic;
        start    : in  std_logic;
        encrypt  : in  std_logic; 
        data_in  : in  std_logic_vector(127 downto 0);
        key_in   : in  std_logic_vector(127 downto 0);
        data_out : out std_logic_vector(127 downto 0);
        done     : out std_logic
    );
end AES128_Universal;

architecture Behavioral of AES128_Universal is

    type sbox_array is array(0 to 255) of std_logic_vector(7 downto 0);
    type word_array is array(0 to 43) of std_logic_vector(31 downto 0);
    type state_array is array(0 to 3, 0 to 3) of std_logic_vector(7 downto 0);
    type rcon_array is array(0 to 9) of std_logic_vector(31 downto 0);
    type state_type is (IDLE, EXPAND, LOAD, ROUND_STEP1, ROUND_STEP2, DONE_STATE);

    signal current_state : state_type := IDLE;
    signal state         : state_array;
    signal round_keys    : word_array;
    signal key_idx       : integer range 0 to 44 := 0;
    signal round_count   : integer range 0 to 10 := 0;
    signal col_idx       : integer range 0 to 3 := 0; -- Added to replace column loops

    constant SBOX : sbox_array := (
        x"63", x"7c", x"77", x"7b", x"f2", x"6b", x"6f", x"c5", x"30", x"01", x"67", x"2b", x"fe", x"d7", x"ab", x"76",
        x"ca", x"82", x"c9", x"7d", x"fa", x"59", x"47", x"f0", x"ad", x"d4", x"a2", x"af", x"9c", x"a4", x"72", x"c0",
        x"b7", x"fd", x"93", x"26", x"36", x"3f", x"f7", x"cc", x"34", x"a5", x"e5", x"f1", x"71", x"d8", x"31", x"15",
        x"04", x"c7", x"23", x"c3", x"18", x"96", x"05", x"9a", x"07", x"12", x"80", x"e2", x"eb", x"27", x"b2", x"75",
        x"09", x"83", x"2c", x"1a", x"1b", x"6e", x"5a", x"a0", x"52", x"3b", x"d6", x"b3", x"29", x"e3", x"2f", x"84",
        x"53", x"d1", x"00", x"ed", x"20", x"fc", x"b1", x"5b", x"6a", x"cb", x"be", x"39", x"4a", x"4c", x"58", x"cf",
        x"d0", x"ef", x"aa", x"fb", x"43", x"4d", x"33", x"85", x"45", x"f9", x"02", x"7f", x"50", x"3c", x"9f", x"a8",
        x"51", x"a3", x"40", x"8f", x"92", x"9d", x"38", x"f5", x"bc", x"b6", x"da", x"21", x"10", x"ff", x"f3", x"d2",
        x"cd", x"0c", x"13", x"ec", x"5f", x"97", x"44", x"17", x"c4", x"a7", x"7e", x"3d", x"64", x"5d", x"19", x"73",
        x"60", x"81", x"4f", x"dc", x"22", x"2a", x"90", x"88", x"46", x"ee", x"b8", x"14", x"de", x"5e", x"0b", x"db",
        x"e0", x"32", x"3a", x"0a", x"49", x"06", x"24", x"5c", x"c2", x"d3", x"ac", x"62", x"91", x"95", x"e4", x"79",
        x"e7", x"c8", x"37", x"6d", x"8d", x"d5", x"4e", x"a9", x"6c", x"56", x"f4", x"ea", x"65", x"7a", x"ae", x"08",
        x"ba", x"78", x"25", x"2e", x"1c", x"a6", x"b4", x"c6", x"e8", x"dd", x"74", x"1f", x"4b", x"bd", x"8b", x"8a",
        x"70", x"3e", x"b5", x"66", x"48", x"03", x"f6", x"0e", x"61", x"35", x"57", x"b9", x"86", x"c1", x"1d", x"9e",
        x"e1", x"f8", x"98", x"11", x"69", x"d9", x"8e", x"94", x"9b", x"1e", x"87", x"e9", x"ce", x"55", x"28", x"df",
        x"8c", x"a1", x"89", x"0d", x"bf", x"e6", x"42", x"68", x"41", x"99", x"2d", x"0f", x"b0", x"54", x"bb", x"16"
    );

    constant INV_SBOX : sbox_array := (
        x"52", x"09", x"6a", x"d5", x"30", x"36", x"a5", x"38", x"bf", x"40", x"a3", x"9e", x"81", x"f3", x"d7", x"fb",
        x"7c", x"e3", x"39", x"82", x"9b", x"2f", x"ff", x"87", x"34", x"8e", x"43", x"44", x"c4", x"de", x"e9", x"cb",
        x"54", x"7b", x"94", x"32", x"a6", x"c2", x"23", x"3d", x"ee", x"4c", x"95", x"0b", x"42", x"fa", x"c3", x"4e",
        x"08", x"2e", x"a1", x"66", x"28", x"d9", x"24", x"b2", x"76", x"5b", x"a2", x"49", x"6d", x"8b", x"d1", x"25",
        x"72", x"f8", x"f6", x"64", x"86", x"68", x"98", x"16", x"d4", x"a4", x"5c", x"cc", x"5d", x"65", x"b6", x"92",
        x"6c", x"70", x"48", x"50", x"fd", x"ed", x"b9", x"da", x"5e", x"15", x"46", x"57", x"a7", x"8d", x"9d", x"84",
        x"90", x"d8", x"ab", x"00", x"8c", x"bc", x"d3", x"0a", x"f7", x"e4", x"58", x"05", x"b8", x"b3", x"45", x"06",
        x"d0", x"2c", x"1e", x"8f", x"ca", x"3f", x"0f", x"02", x"c1", x"af", x"bd", x"03", x"01", x"13", x"8a", x"6b",
        x"3a", x"91", x"11", x"41", x"4f", x"67", x"dc", x"ea", x"97", x"f2", x"cf", x"ce", x"f0", x"b4", x"e6", x"73",
        x"96", x"ac", x"74", x"22", x"e7", x"ad", x"35", x"85", x"e2", x"f9", x"37", x"e8", x"1c", x"75", x"df", x"6e",
        x"47", x"f1", x"1a", x"71", x"1d", x"29", x"c5", x"89", x"6f", x"b7", x"62", x"0e", x"aa", x"18", x"be", x"1b",
        x"fc", x"56", x"3e", x"4b", x"c6", x"d2", x"79", x"20", x"9a", x"db", x"c0", x"fe", x"78", x"cd", x"5a", x"f4",
        x"1f", x"dd", x"a8", x"33", x"88", x"07", x"c7", x"31", x"b1", x"12", x"10", x"59", x"27", x"80", x"ec", x"5f",
        x"60", x"51", x"7f", x"a9", x"19", x"b5", x"4a", x"0d", x"2d", x"e5", x"7a", x"9f", x"93", x"c9", x"9c", x"ef",
        x"a0", x"e0", x"3b", x"4d", x"ae", x"2a", x"f5", x"b0", x"c8", x"eb", x"bb", x"3c", x"83", x"53", x"99", x"61",
        x"17", x"2b", x"04", x"7e", x"ba", x"77", x"d6", x"26", x"e1", x"69", x"14", x"63", x"55", x"21", x"0c", x"7d"
    );

    constant RCON : rcon_array := (
        x"01000000", x"02000000", x"04000000", x"08000000", x"10000000", 
        x"20000000", x"40000000", x"80000000", x"1b000000", x"36000000"
    );

    function gmul(b : std_logic_vector(7 downto 0); factor : integer) return std_logic_vector is
        variable res, t2, t4, t8 : std_logic_vector(7 downto 0);
    begin
        if b(7) = '1' then t2 := (b(6 downto 0) & '0') xor x"1b"; else t2 := b(6 downto 0) & '0'; end if;
        if t2(7) = '1' then t4 := (t2(6 downto 0) & '0') xor x"1b"; else t4 := t2(6 downto 0) & '0'; end if;
        if t4(7) = '1' then t8 := (t4(6 downto 0) & '0') xor x"1b"; else t8 := t4(6 downto 0) & '0'; end if;
        case factor is
            when 2  => res := t2;
            when 3  => res := t2 xor b;
            when 9  => res := t8 xor b;
            when 11 => res := t8 xor t2 xor b;
            when 13 => res := t8 xor t4 xor b;
            when 14 => res := t8 xor t4 xor t2;
            when others => res := b;
        end case;
        return res;
    end function;

begin

    process(clk, rst)
        variable v_state   : state_array;
        variable temp_word : std_logic_vector(31 downto 0);
        variable col_vec   : std_logic_vector(31 downto 0);
    begin
        if rst = '1' then
            current_state <= IDLE;
            done <= '0';
        elsif rising_edge(clk) then
            case current_state is
                when IDLE =>
                    done <= '0';
                    if start = '1' then
                        -- Manual load of initial key words (Replacement for i in 0 to 3)
                        round_keys(0) <= key_in(127 downto 96);
                        round_keys(1) <= key_in(95 downto 64);
                        round_keys(2) <= key_in(63 downto 32);
                        round_keys(3) <= key_in(31 downto 0);
                        key_idx <= 4;
                        current_state <= EXPAND;
                    end if;

                when EXPAND =>
                    if key_idx < 44 then
                        temp_word := round_keys(key_idx-1);
                        if key_idx mod 4 = 0 then
                            temp_word := temp_word(23 downto 0) & temp_word(31 downto 24);
                            temp_word(31 downto 24) := SBOX(to_integer(unsigned(temp_word(31 downto 24))));
                            temp_word(23 downto 16) := SBOX(to_integer(unsigned(temp_word(23 downto 16))));
                            temp_word(15 downto 8)  := SBOX(to_integer(unsigned(temp_word(15 downto 8))));
                            temp_word(7 downto 0)   := SBOX(to_integer(unsigned(temp_word(7 downto 0))));
                            temp_word := temp_word xor RCON((key_idx/4)-1);
                        end if;
                        round_keys(key_idx) <= round_keys(key_idx-4) xor temp_word;
                        key_idx <= key_idx + 1;
                    else
                        current_state <= LOAD;
                    end if;

                when LOAD =>
                    -- Manual Load of initial data (No loops)
                    if encrypt = '1' then temp_word := round_keys(0); else temp_word := round_keys(40); end if;
                    state(0,0) <= data_in(127 downto 120) xor temp_word(31 downto 24);
                    state(1,0) <= data_in(119 downto 112) xor temp_word(23 downto 16);
                    state(2,0) <= data_in(111 downto 104) xor temp_word(15 downto 8);
                    state(3,0) <= data_in(103 downto 96)  xor temp_word(7 downto 0);

                    if encrypt = '1' then temp_word := round_keys(1); else temp_word := round_keys(41); end if;
                    state(0,1) <= data_in(95 downto 88) xor temp_word(31 downto 24);
                    state(1,1) <= data_in(87 downto 80) xor temp_word(23 downto 16);
                    state(2,1) <= data_in(79 downto 72) xor temp_word(15 downto 8);
                    state(3,1) <= data_in(71 downto 64) xor temp_word(7 downto 0);

                    if encrypt = '1' then temp_word := round_keys(2); else temp_word := round_keys(42); end if;
                    state(0,2) <= data_in(63 downto 56) xor temp_word(31 downto 24);
                    state(1,2) <= data_in(55 downto 48) xor temp_word(23 downto 16);
                    state(2,2) <= data_in(47 downto 40) xor temp_word(15 downto 8);
                    state(3,2) <= data_in(39 downto 32) xor temp_word(7 downto 0);

                    if encrypt = '1' then temp_word := round_keys(3); else temp_word := round_keys(43); end if;
                    state(0,3) <= data_in(31 downto 24) xor temp_word(31 downto 24);
                    state(1,3) <= data_in(23 downto 16) xor temp_word(23 downto 16);
                    state(2,3) <= data_in(15 downto 8)  xor temp_word(15 downto 8);
                    state(3,3) <= data_in(7 downto 0)   xor temp_word(7 downto 0);

                    round_count <= 1;
                    col_idx <= 0;
                    current_state <= ROUND_STEP1;

                when ROUND_STEP1 =>
                    -- Part 1: SubBytes and ShiftRows (Manual mapping, no loops)
                    if encrypt = '1' then
                        v_state(0,0) := SBOX(to_integer(unsigned(state(0,0))));
                        v_state(0,1) := SBOX(to_integer(unsigned(state(0,1))));
                        v_state(0,2) := SBOX(to_integer(unsigned(state(0,2))));
                        v_state(0,3) := SBOX(to_integer(unsigned(state(0,3))));
                        v_state(1,0) := SBOX(to_integer(unsigned(state(1,1)))); 
                        v_state(1,1) := SBOX(to_integer(unsigned(state(1,2)))); 
                        v_state(1,2) := SBOX(to_integer(unsigned(state(1,3)))); 
                        v_state(1,3) := SBOX(to_integer(unsigned(state(1,0))));
                        v_state(2,0) := SBOX(to_integer(unsigned(state(2,2)))); 
                        v_state(2,1) := SBOX(to_integer(unsigned(state(2,3)))); 
                        v_state(2,2) := SBOX(to_integer(unsigned(state(2,0)))); 
                        v_state(2,3) := SBOX(to_integer(unsigned(state(2,1))));
                        v_state(3,0) := SBOX(to_integer(unsigned(state(3,3)))); 
                        v_state(3,1) := SBOX(to_integer(unsigned(state(3,0)))); 
                        v_state(3,2) := SBOX(to_integer(unsigned(state(3,1)))); 
                        v_state(3,3) := SBOX(to_integer(unsigned(state(3,2))));
                    else
                        -- Inverse ShiftRows
                        v_state(0,0) := state(0,0); v_state(0,1) := state(0,1); v_state(0,2) := state(0,2); v_state(0,3) := state(0,3);
                        v_state(1,0) := state(1,3); v_state(1,1) := state(1,0); v_state(1,2) := state(1,1); v_state(1,3) := state(1,2);
                        v_state(2,0) := state(2,2); v_state(2,1) := state(2,3); v_state(2,2) := state(2,0); v_state(2,3) := state(2,1);
                        v_state(3,0) := state(3,1); v_state(3,1) := state(3,2); v_state(3,2) := state(3,3); v_state(3,3) := state(3,0);
                        -- Inverse SubBytes (Manual unrolling)
                        v_state(0,0) := INV_SBOX(to_integer(unsigned(v_state(0,0))));
                        v_state(1,0) := INV_SBOX(to_integer(unsigned(v_state(1,0))));
                        v_state(2,0) := INV_SBOX(to_integer(unsigned(v_state(2,0))));
                        v_state(3,0) := INV_SBOX(to_integer(unsigned(v_state(3,0))));
                        v_state(0,1) := INV_SBOX(to_integer(unsigned(v_state(0,1))));
                        v_state(1,1) := INV_SBOX(to_integer(unsigned(v_state(1,1))));
                        v_state(2,1) := INV_SBOX(to_integer(unsigned(v_state(2,1))));
                        v_state(3,1) := INV_SBOX(to_integer(unsigned(v_state(3,1))));
                        v_state(0,2) := INV_SBOX(to_integer(unsigned(v_state(0,2))));
                        v_state(1,2) := INV_SBOX(to_integer(unsigned(v_state(1,2))));
                        v_state(2,2) := INV_SBOX(to_integer(unsigned(v_state(2,2))));
                        v_state(3,2) := INV_SBOX(to_integer(unsigned(v_state(3,2))));
                        v_state(0,3) := INV_SBOX(to_integer(unsigned(v_state(0,3))));
                        v_state(1,3) := INV_SBOX(to_integer(unsigned(v_state(1,3))));
                        v_state(2,3) := INV_SBOX(to_integer(unsigned(v_state(2,3))));
                        v_state(3,3) := INV_SBOX(to_integer(unsigned(v_state(3,3))));
                    end if;
                    state <= v_state;
                    col_idx <= 0;
                    current_state <= ROUND_STEP2;

                when ROUND_STEP2 =>
                    v_state := state;
                    if encrypt = '1' then
                        -- Part 2: MixColumns (Processed 1 column per clock, No Loops)
                        if round_count < 10 then
                            col_vec(31 downto 24) := gmul(v_state(0,col_idx),2) xor gmul(v_state(1,col_idx),3) xor v_state(2,col_idx) xor v_state(3,col_idx);
                            col_vec(23 downto 16) := v_state(0,col_idx) xor gmul(v_state(1,col_idx),2) xor gmul(v_state(2,col_idx),3) xor v_state(3,col_idx);
                            col_vec(15 downto 8)  := v_state(0,col_idx) xor v_state(1,col_idx) xor gmul(v_state(2,col_idx),2) xor gmul(v_state(3,col_idx),3);
                            col_vec(7 downto 0)   := gmul(v_state(0,col_idx),3) xor v_state(1,col_idx) xor v_state(2,col_idx) xor gmul(v_state(3,col_idx),2);
                            v_state(0,col_idx) := col_vec(31 downto 24);
                            v_state(1,col_idx) := col_vec(23 downto 16);
                            v_state(2,col_idx) := col_vec(15 downto 8);
                            v_state(3,col_idx) := col_vec(7 downto 0);
                        end if;

                        if col_idx = 3 or round_count = 10 then
                            -- AddRoundKey after all columns are mixed
                            temp_word := round_keys(round_count*4 + 0);
                            v_state(0,0) := v_state(0,0) xor temp_word(31 downto 24);
                            v_state(1,0) := v_state(1,0) xor temp_word(23 downto 16);
                            v_state(2,0) := v_state(2,0) xor temp_word(15 downto 8);
                            v_state(3,0) := v_state(3,0) xor temp_word(7 downto 0);
                            temp_word := round_keys(round_count*4 + 1);
                            v_state(0,1) := v_state(0,1) xor temp_word(31 downto 24);
                            v_state(1,1) := v_state(1,1) xor temp_word(23 downto 16);
                            v_state(2,1) := v_state(2,1) xor temp_word(15 downto 8);
                            v_state(3,1) := v_state(3,1) xor temp_word(7 downto 0);
                            temp_word := round_keys(round_count*4 + 2);
                            v_state(0,2) := v_state(0,2) xor temp_word(31 downto 24);
                            v_state(1,2) := v_state(1,2) xor temp_word(23 downto 16);
                            v_state(2,2) := v_state(2,2) xor temp_word(15 downto 8);
                            v_state(3,2) := v_state(3,2) xor temp_word(7 downto 0);
                            temp_word := round_keys(round_count*4 + 3);
                            v_state(0,3) := v_state(0,3) xor temp_word(31 downto 24);
                            v_state(1,3) := v_state(1,3) xor temp_word(23 downto 16);
                            v_state(2,3) := v_state(2,3) xor temp_word(15 downto 8);
                            v_state(3,3) := v_state(3,3) xor temp_word(7 downto 0);
                            
                            state <= v_state;
                            if round_count = 10 then current_state <= DONE_STATE; else round_count <= round_count + 1; current_state <= ROUND_STEP1; end if;
                        else
                            state <= v_state;
                            col_idx <= col_idx + 1;
                        end if;
                    else
                        -- Decryption Path (Loop-free)
                        temp_word := round_keys((10-round_count)*4 + col_idx);
                        v_state(0,col_idx) := v_state(0,col_idx) xor temp_word(31 downto 24);
                        v_state(1,col_idx) := v_state(1,col_idx) xor temp_word(23 downto 16);
                        v_state(2,col_idx) := v_state(2,col_idx) xor temp_word(15 downto 8);
                        v_state(3,col_idx) := v_state(3,col_idx) xor temp_word(7 downto 0);

                        if round_count < 10 then
                            col_vec(31 downto 24) := gmul(v_state(0,col_idx),14) xor gmul(v_state(1,col_idx),11) xor gmul(v_state(2,col_idx),13) xor gmul(v_state(3,col_idx),9);
                            col_vec(23 downto 16) := gmul(v_state(0,col_idx),9)  xor gmul(v_state(1,col_idx),14) xor gmul(v_state(2,col_idx),11) xor gmul(v_state(3,col_idx),13);
                            col_vec(15 downto 8)  := gmul(v_state(0,col_idx),13) xor gmul(v_state(1,col_idx),9)  xor gmul(v_state(2,col_idx),14) xor gmul(v_state(3,col_idx),11);
                            col_vec(7 downto 0)   := gmul(v_state(0,col_idx),11) xor gmul(v_state(1,col_idx),13) xor gmul(v_state(2,col_idx),9)  xor gmul(v_state(3,col_idx),14);
                            v_state(0,col_idx) := col_vec(31 downto 24);
                            v_state(1,col_idx) := col_vec(23 downto 16);
                            v_state(2,col_idx) := col_vec(15 downto 8);
                            v_state(3,col_idx) := col_vec(7 downto 0);
                        end if;

                        state <= v_state;
                        if col_idx = 3 then
                            col_idx <= 0;
                            if round_count = 10 then current_state <= DONE_STATE; else round_count <= round_count + 1; current_state <= ROUND_STEP1; end if;
                        else
                            col_idx <= col_idx + 1;
                        end if;
                    end if;

                when DONE_STATE =>
                    -- Manual output mapping (No loops)
                    data_out(127 downto 120) <= state(0,0); data_out(119 downto 112) <= state(1,0); data_out(111 downto 104) <= state(2,0); data_out(103 downto 96)  <= state(3,0);
                    data_out(95  downto 88)  <= state(0,1); data_out(87  downto 80)  <= state(1,1); data_out(79  downto 72)  <= state(2,1); data_out(71  downto 64)  <= state(3,1);
                    data_out(63  downto 56)  <= state(0,2); data_out(55  downto 48)  <= state(1,2); data_out(47  downto 40)  <= state(2,2); data_out(39  downto 32)  <= state(3,2);
                    data_out(31  downto 24)  <= state(0,3); data_out(23  downto 16)  <= state(1,3); data_out(15  downto 8)   <= state(2,3); data_out(7   downto 0)   <= state(3,3);
                    done <= '1';
                    current_state <= IDLE;
            end case;
        end if;
    end process;
end Behavioral;
