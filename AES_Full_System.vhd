library IEEE;
use IEEE.STD_LOGIC_1164.ALL;
use IEEE.NUMERIC_STD.ALL;

entity AES_Full_System is
    port (
        clk           : in  std_logic;
        rst           : in  std_logic;
        start_process : in  std_logic;
        -- Configuration
        key_in        : in  std_logic_vector(127 downto 0);
        -- RAM Interface (Source)
        ram_addr_rd   : out std_logic_vector(7 downto 0);
        ram_data_rd   : in  std_logic_vector(127 downto 0);
        -- RAM Interface (Destination)
        ram_addr_wr   : out std_logic_vector(7 downto 0);
        ram_data_wr   : out std_logic_vector(127 downto 0);
        ram_we        : out std_logic;
        -- Status
        system_done   : out std_logic
    );
end AES_Full_System;

architecture Behavioral of AES_Full_System is

    ---------------------------------------------------------------------------
    -- Internal AES Core Component
    ---------------------------------------------------------------------------
    component AES128_Universal is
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
    end component;

    ---------------------------------------------------------------------------
    -- Signals
    ---------------------------------------------------------------------------
    type ctrl_state is (IDLE, FETCH_FIRST, FETCH_NEXT, WAIT_AES, WRITE_BACK, FINAL_BYTE, FINISHED, wait_for_buffer); -- new wait for buffer is added
    signal state : ctrl_state := IDLE;

    -- Data Buffers
    signal buffer_curr     : std_logic_vector(127 downto 0);
    signal buffer_next     : std_logic_vector(127 downto 0);
    signal buffer_out_prev : std_logic_vector(127 downto 0); -- Stores AES tail for alignment
    
    -- AES Handshake
    signal aes_start   : std_logic := '0';
    signal aes_done    : std_logic;
    signal aes_in      : std_logic_vector(127 downto 0);
    signal aes_out     : std_logic_vector(127 downto 0);
    
    -- Counters/Pointers
    signal block_count : integer range 0 to 8 := 0;
    signal rd_ptr      : unsigned(7 downto 0) := (others => '0');
    signal wr_ptr      : unsigned(7 downto 0) := (others => '0');

begin

    ---------------------------------------------------------------------------
    -- AES Core Instance
    ---------------------------------------------------------------------------
    AES_CORE_INST : AES128_Universal
    port map (
        clk      => clk,
        rst      => rst,
        start    => aes_start,
        encrypt  => '0', -- Decryption Mode
        data_in  => aes_in,
        key_in   => key_in,
        data_out => aes_out,
        done     => aes_done
    );

    ---------------------------------------------------------------------------
    -- Main Control Process
    ---------------------------------------------------------------------------
    process(clk)
    begin
        if rising_edge(clk) then
            if rst = '1' then
                state       <= IDLE;
                ram_we      <= '0';
                system_done <= '0';
                aes_start   <= '0';
                block_count <= 0;
            else
                case state is
                    
                    when IDLE =>
                        system_done <= '0';
                        ram_we      <= '0';
                        if start_process = '1' then
                            rd_ptr      <= (others => '0');
                            wr_ptr      <= (others => '0');
                            block_count <= 0;
                            ram_addr_rd <= x"00";
                            state       <= FETCH_FIRST;
                        end if;

                    when FETCH_FIRST =>
                        -- Cycle 1: Capture RAM(0) which contains the Header
                        buffer_curr <= ram_data_rd; 
                        ram_addr_rd <= x"01";
                        --state       <= FETCH_NEXT;
                        state       <= wait_for_buffer; -- new line added
                        -- new line added start
                   when    wait_for_buffer =>
                       state       <= FETCH_NEXT;
                       
                       -- new line added end

                    when FETCH_NEXT =>
                        -- Cycle 2+: Capture Next block and align Input
                        buffer_next <= ram_data_rd;
                        -- Skip 5 bytes (127:88) of current buffer, take 5 bytes of incoming
                        aes_in      <= buffer_curr(87 downto 0) & ram_data_rd(127 downto 88);
                        aes_start   <= '1';
                        state       <= WAIT_AES;

                    when WAIT_AES =>
                        aes_start <= '0';
                        if aes_done = '1' then
                            -- OUTPUT ALIGNMENT: 
                            -- Start with original header, then decrypted data
                            if block_count = 0 then
                                -- Write 0: [Header (5B)] & [Decrypted Data (11B)]
                                ram_data_wr <= buffer_curr(127 downto 88) & aes_out(127 downto 40);
                            else
                                -- Write 1-7: [Decrypted Tail (5B)] & [New Decrypted Head (11B)]
                                ram_data_wr <= buffer_out_prev(39 downto 0) & aes_out(127 downto 40);
                            end if;
                            
                            buffer_out_prev <= aes_out; -- Save current tail for next write
                            ram_we          <= '1';
                            ram_addr_wr     <= std_logic_vector(wr_ptr);
                            state           <= WRITE_BACK;
                        end if;

                    when WRITE_BACK =>
                        ram_we <= '0';
                        wr_ptr <= wr_ptr + 1;
                        if block_count = 7 then 
                            state <= FINAL_BYTE;
                        else
                            buffer_curr <= buffer_next;
                            block_count <= block_count + 1;
                            -- Request next block early
                            ram_addr_rd <= std_logic_vector(wr_ptr + 2);
                            state       <= FETCH_NEXT;
                        end if;

                    when FINAL_BYTE =>
                        -- Last Write: [Last 5B Data] & [Footer (1B)] & [Padding (10B)]
                        ram_addr_wr <= std_logic_vector(wr_ptr);
                        ram_data_wr <= buffer_out_prev(39 downto 0) & x"FF" & x"00000000000000000000";
                        ram_we      <= '1';
                        state       <= FINISHED;

                    when FINISHED =>
                        ram_we      <= '0';
                        system_done <= '1';
                        state       <= IDLE;

                    when others =>
                        state <= IDLE;
                end case;
            end if;
        end if;
    end process;

end Behavioral;
