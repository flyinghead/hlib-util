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
import java.util.ArrayList;
import java.util.List;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.StructConverter;
import ghidra.app.util.bin.StructConverterUtil;
import ghidra.program.model.data.DataType;
import ghidra.util.exception.DuplicateNameException;

public class SysRofModuleHeader implements StructConverter
{
	public static final int MTYPE_ABS_LM = 0;
	public static final int MTYPE_REL_LM = 1;
	public static final int MTYPE_OMS_OR_LMS = 2;
	public static final int MTYPE_UNSPEC = 0xf;

	private int type;
	private String buildDate;
	private short unitCount;
	private String version;
	private byte addrUpdate;
	private boolean segmentId;
	private int addressFieldLen;
	private byte spaceWithinSegment;
	private byte segmentSize;
	private byte segmentShift;
	private byte entryPoint;
	private short unitAppearNumber;
	private short sectionAppearNumber;
	private int address;
	private String osName;
	private String sysName;
	private String moduleName;
	private String cpuName;
	
	List<SysRofUnitHeader> units = new ArrayList<>(); 
	
	public SysRofModuleHeader(BinaryReader reader) throws IOException, SysRofException
	{
		if ((reader.readNextByte() & 0x7f) != 4)
			throw new SysRofException("Internal error: invalid module header");
		byte len = reader.readNextByte();
		long end = reader.getPointerIndex() + (len & 0xff) - 2;
		type = (reader.readNextByte() >> 4) & 0xf;
		buildDate = reader.readNextAsciiString(12);
		unitCount = reader.readNextShort();
		reader.readNextByte(); // code
		version = reader.readNextAsciiString(4);
		addrUpdate = reader.readNextByte();
		int i = reader.readNextByte();
		segmentId = (i & 0x80) != 0;
		addressFieldLen = (i >> 3) & 0xf;
		spaceWithinSegment = reader.readNextByte();
		segmentSize = reader.readNextByte();
		segmentShift = reader.readNextByte();
		entryPoint = reader.readNextByte();
		if (entryPoint != 0)
		{
			if (type != MTYPE_ABS_LM)
			{
				unitAppearNumber = reader.readNextShort();
				sectionAppearNumber = reader.readNextShort();
			}
			//else if (segmented)
			//	segmentAddr = reader.readNext?();
			else
				address = reader.readNextInt();
		}
		osName = reader.readNextAsciiString(reader.readNextByte());
		sysName = reader.readNextAsciiString(reader.readNextByte());
		moduleName = reader.readNextAsciiString(reader.readNextByte());
		cpuName = reader.readNextAsciiString(reader.readNextByte());
		reader.setPointerIndex(end);
	}
	
	public int getAddress() {
		return address;
	}

	public List<SysRofUnitHeader> getUnits() {
		return units;
	}
	
	public void addUnit(SysRofUnitHeader unit) {
		units.add(unit);
	}

	@Override
	public DataType toDataType() throws DuplicateNameException, IOException {
		return StructConverterUtil.toDataType(SysRofModuleHeader.class);
	}

	@Override
	public String toString() {
		return "SysRofModuleHeader [type=" + type + ", buildDate=" + buildDate + ", unitCount=" + unitCount
				+ ", version=" + version + ", addrUpdate=" + addrUpdate + ", segmentId=" + segmentId
				+ ", addressFieldLen=" + addressFieldLen + ", spaceWithinSegment=" + spaceWithinSegment
				+ ", segmentSize=" + segmentSize + ", segmentShift=" + segmentShift + ", entryPoint=" + entryPoint
				+ ", unitAppearNumber=" + unitAppearNumber + ", sectionAppearNumber=" + sectionAppearNumber
				+ ", address=" + address + ", osName=" + osName + ", sysName=" + sysName + ", moduleName=" + moduleName
				+ ", cpuName=" + cpuName + "]";
	}

}
