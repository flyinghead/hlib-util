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

public class SysRofObjectData {
	private int address = -1;
	private long dataOffset;
	private long dataLen;
	private int compReps;

	public SysRofObjectData(BinaryReader reader) throws IOException, SysRofException {
		if ((reader.readNextByte() & 0x7f) != 0x1c)
			throw new SysRofException("Internal error: invalid object header");
		byte len = reader.readNextByte();
		long end = reader.getPointerIndex() + (len & 0xff) - 2;

		byte b = reader.readNextByte(); // starting addr flag, compression flag
		if ((b & 0x80) != 0)
			address = reader.readNextInt();
		if ((b & 0x40) != 0)
			compReps = reader.readNextInt();
		dataLen = reader.readNextByte() & 0xff;
		dataOffset = reader.getPointerIndex();
		reader.setPointerIndex(end);
	}

	public int getAddress() {
		return address;
	}

	public void setAddress(int address) {
		this.address = address;
	}

	public long getDataOffset() {
		return dataOffset;
	}

	public long getDataLen() {
		return dataLen;
	}

	public int getCompReps() {
		return compReps;
	}

	@Override
	public String toString() {
		return "SysRofObjectData [address=" + address + ", dataOffset=" + dataOffset + ", dataLen=" + dataLen
				+ ", compReps=" + compReps + "]";
	}
}
