export default function ValidityOptions({ maxDays }: { maxDays?: number }) {
  const days = [1, 30, 90, 180, 365]
  if (maxDays && !days.includes(maxDays)) days.push(maxDays)
  return <>
    <option value={0}>CA default</option>
    {days.sort((a, b) => a - b).filter(day => maxDays === undefined || day <= maxDays).map(day =>
      <option key={day} value={day}>{day === 365 ? '1 year' : day === 1 ? '1 day' : `${day} days`}</option>)}
  </>
}
