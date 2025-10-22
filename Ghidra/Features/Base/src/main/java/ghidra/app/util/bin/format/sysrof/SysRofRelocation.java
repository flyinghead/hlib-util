/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.bin.format.sysrof;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;

public class SysRofRelocation 
{
	public static final int OP_SEC_REF = 0;
	public static final int OP_RELOC_ADDR = 1;
	public static final int OP_EXT_REF = 2;

	private int boundary;
	private boolean apol;
	private boolean segment;
	private boolean sign;
	private boolean check;
	private int address;
	private byte bitloc;
	private byte flen;
	private byte bcount;
	private byte operator;
	
	private short symbol;
	
	private short section;
	private byte opcode;
	private byte addend_len;
	private int addend;
	private byte plus_opcode;

	public SysRofRelocation(BinaryReader reader) throws IOException, SysRofException
	{
		byte b = reader.readNextByte();
		boundary = (b >> 4) & 0xf;
		apol = (b & 8) != 0;
		segment = (b & 4) != 0;
		sign = (b & 2) != 0;
		check = (b & 1) != 0;
		address = reader.readNextInt();
		bitloc = reader.readNextByte();		// 18
		flen = reader.readNextByte();		// 08
		bcount = reader.readNextByte();		// 10
		operator = reader.readNextByte();	// 08
		
//		if (operator == OP_EXT_REF)
//			symbol = reader.readNextShort();
//		else if (operator == OP_SEC_REF || operator == 8) // FIXME
//		{
			section = reader.readNextShort();	// 0808
			opcode = reader.readNextByte();		// 00
			addend_len = reader.readNextByte(); // 08
			//addend = reader.readNextInt();		// 040200?? ou 040000??
												// 02 ext ref, 00 sec ref ?
			byte len = reader.readNextByte(); // 4 or more
			operator = reader.readNextByte(); // 02 external ref, 00 section ref
			if (operator == OP_SEC_REF)
				section = reader.readNextShort();
			else if (operator == OP_EXT_REF)
				symbol = reader.readNextShort();	// sym #?s
			else
				reader.readNextShort();
			//	throw new SysRofException("Unsupported relocation operator " + operator);
			plus_opcode = reader.readNextByte();	// ff
			if (len > 4)
				reader.readNextByteArray(len - 4);
//		}
//		else if (operator == OP_RELOC_ADDR)
//			reader.readNextShort(); // dunno
		//reader.readNextByte(); // end?
	}

	public void relocate(int offset) {
		address += offset;
	}

	@Override
	public String toString() {
		return "SysRofRelocation [boundary=" + boundary + ", apol=" + apol + ", segment=" + segment + ", sign=" + sign
				+ ", check=" + check + ", address=" + address + ", bitloc=" + bitloc + ", flen=" + flen + ", bcount="
				+ bcount + ", operator=" + operator + ", symbol=" + symbol + ", section=" + section + ", opcode="
				+ opcode + ", addend_len=" + addend_len + ", addend=" + addend + ", plus_opcode=" + plus_opcode + "]";
	}

	public int getAddress() {
		return address;
	}

	public short getSymbol() {
		return symbol;
	}

	public byte getOperator() {
		return operator;
	}

	public short getSection() {
		return section;
	}
}
