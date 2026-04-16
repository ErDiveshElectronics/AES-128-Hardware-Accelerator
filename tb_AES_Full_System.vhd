    --    x"122204550097da789ce8f7ecc0837ea3", 
     --   x"ecb1fff86937795d7864205ac1f06769", 
      --  x"b8905b17448faed38f3958f52ec8a8a3",
   --     x"45175b79265dae1e4059a81de2258f5d",
    --    x"cbc0166292a0351da70505a412c344af",
    --    x"84dfe5dc95aa464a96218b17584d4429",
   --     x"3b3245bba4aa464a96218b17584d4429",
     --   x"3b3245bba47e59a09f88e54c878d2728",
       -- x"553c59ffd7ff00000000000000000000"
        -- 2. Reset System
library IEEE;
        use IEEE.STD_LOGIC_1164.ALL;
        use IEEE.NUMERIC_STD.ALL;
        
        entity tb_AES_Full_System is
        end tb_AES_Full_System;
        
        architecture Behavioral of tb_AES_Full_System is
        
            component AES_Full_System
                port (
                    clk, rst, start_process : in std_logic;
                    key_in        : in std_logic_vector(127 downto 0);
                    ram_addr_rd   : out std_logic_vector(7 downto 0);
                    ram_data_rd   : in std_logic_vector(127 downto 0);
                    ram_addr_wr   : out std_logic_vector(7 downto 0);
                    ram_data_wr   : out std_logic_vector(127 downto 0);
                    ram_we        : out std_logic;
                    system_done   : out std_logic
                );
            end component;
        
            signal clk, rst, start_process, ram_we, system_done : std_logic := '0';
            signal key_in, ram_data_rd, ram_data_wr : std_logic_vector(127 downto 0);
            signal ram_addr_rd, ram_addr_wr : std_logic_vector(7 downto 0);
        
            type ram_array is array (0 to 15) of std_logic_vector(127 downto 0);
            signal source_ram : ram_array := (others => (others => '0'));
            signal dest_ram   : ram_array := (others => (others => '0'));
        
        begin
            uut: AES_Full_System port map (clk, rst, start_process, key_in, ram_addr_rd, 
                                           ram_data_rd, ram_addr_wr, ram_data_wr, ram_we, system_done);
        
            clk <= not clk after 5 ns;
        
            -- Sync RAM Simulation
            process(clk) begin
                if rising_edge(clk) then
                    ram_data_rd <= source_ram(to_integer(unsigned(ram_addr_rd)));
                    if ram_we = '1' then
                        dest_ram(to_integer(unsigned(ram_addr_wr))) <= ram_data_wr;
                    end if;
                end if;
            end process;
        
            stim: process begin
                -- Setup 134 bytes: [5B Header] [128B Cipher] [1B Footer]
               -- source_ram(0) <= x"122204550097da789ce8f7ecc0837ea3"; -- H(5) + D(11)
                source_ram(0) <= x"122204550097da789ce8f7ecc0837ea3";
                source_ram(1) <= x"ecb1fff86937795d7864205ac1f06769";
                source_ram(2) <= x"b8905b17448faed38f3958f52ec8a8a3";
                source_ram(3) <= x"45175b79265dae1e4059a81de2258f5d";
                source_ram(4) <= x"cbc0166292a0351da70505a412c344af";
                source_ram(5) <= x"84dfe5dc95aa464a96218b17584d4429";
                source_ram(6) <= x"3b3245bba4aa464a96218b17584d4429";
                source_ram(7) <= x"3b3245bba47e59a09f88e54c878d2728";
                source_ram(8) <= x"553c59ffd7ff00000000000000000000"; -- D(5) + F(1)
        
                key_in <= x"53454352455400000000000000000000"; 
                rst <= '1'; 
                wait for 20 ns; 
                rst <= '0';
                wait for 20 ns; 
                start_process <= '1'; 
                wait for 10 ns; 
                start_process <= '0';
                wait until system_done = '1'; 
                wait for 100 ns;
                assert false report "Simulation Finished - Check dest_ram for Header AABBCCDDEE" severity note;
                wait;
            end process;
        end Behavioral;
